#!/usr/bin/env python3
"""MQTT replies follow the protocol (#4485).

PUBLISH, SUBSCRIBE and UNSUBSCRIBE are read by their real frame length
(the MQTT "remaining length"), and each acknowledgment is built from that:
one return code per topic filter in SUBACK, UNSUBACK for UNSUBSCRIBE, and a
remaining length that matches the bytes sent. The other replies (CONNACK,
PUBCOMP, PINGRESP) stay as they are.
"""

from pathlib import Path

MARKER = "honeypot-stack: MQTT framed replies (#4485)"
TARGET = Path("/opt/dionaea/lib/dionaea/python/dionaea/mqtt/mqtt.py")

OLD_ENTRY = """	def handle_io_in(self, data):
		l=0
"""

NEW_ENTRY = f"""	def handle_io_in(self, data):
		# --- {MARKER} ---
		if data and (data[0] >> 4 == 3 or data[0] in (0x82, 0xa2)):
			return self._framed(data)
		# --- end {MARKER} ---
		l=0
"""

OLD_METHOD = """	def process(self, PacketType, p):
"""

NEW_METHOD = f"""	# --- {MARKER} ---
	def _framed(self, data):
		used = 0
		while used < len(data):
			head = data[used]
			if not (head >> 4 == 3 or head in (0x82, 0xa2)):
				return len(data)
			size, pos = 0, used + 1
			for shift in (0, 7, 14, 21):
				if pos >= len(data):
					return used
				size |= (data[pos] & 0x7f) << shift
				pos += 1
				if not data[pos - 1] & 0x80:
					break
			else:
				return self._reject(data)
			if size > 1048576:
				return self._reject(data)
			if pos + size > len(data):
				return used
			if not self._reply(head, data[pos:pos + size]):
				return self._reject(data)
			used = pos + size
		return used

	def _reply(self, head, body):
		def take(at):
			end = at + 2 + int.from_bytes(body[at:at + 2], "big")
			if at + 2 > len(body) or end > len(body):
				raise ValueError("short MQTT string")
			return body[at + 2:end], end

		try:
			if head >> 4 == 3:
				qos = head >> 1 & 3
				topic, at = take(0)
				mid = body[at:at + 2] if qos else b""
				if qos == 3 or (qos and len(mid) != 2):
					return False
				i = incident("dionaea.modules.python.mqtt.publish")
				i.con = self
				i.publishtopic = topic
				i.publishmessage = body[at + len(mid):]
				i.report()
				if qos:
					self.send(bytes([0x40 if qos == 1 else 0x50, 2]) + mid)
				return True

			mid, at, topics, codes = body[:2], 2, [], bytearray()
			while at < len(body):
				topic, at = take(at)
				topics.append(topic)
				if head == 0x82:
					if at >= len(body) or body[at] > 2:
						return False
					codes.append(body[at])
					at += 1
			if len(mid) != 2 or not topics:
				return False
		except ValueError:
			return False

		i = incident("dionaea.modules.python.mqtt.subscribe")
		i.con = self
		i.subscribemessageid = int.from_bytes(mid, "big")
		i.subscribetopic = topics[0]
		i.report()

		payload = mid + bytes(codes)
		size, length = len(payload), bytearray()
		while True:
			size, digit = divmod(size, 128)
			length.append(digit | (0x80 if size else 0))
			if not size:
				break
		self.send(bytes([0x90 if head == 0x82 else 0xb0]) + bytes(length) + payload)
		return True

	def _reject(self, data):
		logger.warning("Bad MQTT packet")
		self.close()
		return len(data)
	# --- end {MARKER} ---

	def process(self, PacketType, p):
"""


def apply_patch(target=TARGET):
    """Patch mqtt.py in place. Returns the message describing what happened."""
    text = target.read_text()
    if MARKER in text:
        return f"mqtt_patch: {target} already patched, skipping"
    if text.count(OLD_ENTRY) != 1 or text.count(OLD_METHOD) != 1:
        raise SystemExit(
            "mqtt_patch: expected exactly one handle_io_in and one process, refusing to patch blind"
        )
    text = text.replace(OLD_ENTRY, NEW_ENTRY, 1).replace(OLD_METHOD, NEW_METHOD, 1)
    target.write_text(text)
    return f"mqtt_patch: replies are framed by their real length in {target}"


if __name__ == "__main__":
    print(apply_patch())
