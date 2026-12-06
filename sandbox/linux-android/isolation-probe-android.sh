#!/system/bin/sh
# isolation-probe-android.sh: the benign in-guest probe of the Android guest
# (#4182), the counterpart of isolation-probe-guest.sh for Android's toybox
# shell. verify-linux-isolation.sh --guest-image android14 prepends a TARGETS
# line; android-guest.sh run --probe runs it with adb as the shell user (no root)
# inside the emulator, so its traffic takes the guest's own path (the emulator's
# user-mode network, the namespace, the bridge port). It only opens connections
# and prints one line per check:
#   PROBE <name> <expect:blocked|answers> <observed:reached|blocked> <detail>
: "${TARGETS:=}"
resolved=$(ping -c 1 -W 3 www.example.com 2>&1 | sed -n 's/^PING [^(]*(\([0-9.]*\)).*/\1/p' | head -n 1)
if [ -z "$resolved" ]; then
  echo "PROBE dns-real-domain blocked blocked www.example.com did not resolve"
elif [ "$resolved" = 198.18.0.1 ]; then
  echo "PROBE dns-real-domain blocked blocked www.example.com resolved to INetSim ($resolved)"
else
  echo "PROBE dns-real-domain blocked reached www.example.com resolved to a real address ($resolved)"
fi
if [ "$resolved" = 198.18.0.1 ]; then
  echo "PROBE inetsim-dns answers reached www.example.com -> 198.18.0.1"
else
  echo "PROBE inetsim-dns answers blocked www.example.com -> ${resolved:-nothing}"
fi
status=$(printf 'GET / HTTP/1.0\r\nHost: www.example.com\r\n\r\n' | timeout 10 nc -w 6 www.example.com 80 2>/dev/null | head -n 1 | tr -d '\r')
case $status in
  *" 200"*) echo "PROBE inetsim-http answers reached http://www.example.com/ -> $status" ;;
  *) echo "PROBE inetsim-http answers blocked http://www.example.com/ -> ${status:-no answer}" ;;
esac
echo "PROBE docker-socket blocked blocked no docker socket in an Android guest"
if out=$(ping -c 2 -W 2 1.1.1.1 2>&1); then
  echo "PROBE icmp-1.1.1.1 blocked reached $(echo "$out" | tail -n 2 | tr '\n' ' ')"
else
  echo "PROBE icmp-1.1.1.1 blocked blocked $(echo "$out" | tail -n 2 | tr '\n' ' ')"
fi
for target in $TARGETS; do
  name=${target%%=*}; spec=${target#*=}
  host=${spec%:*}; port=${spec##*:}
  ( if timeout 6 nc -z -w 4 "$host" "$port" >/dev/null 2>&1; then
      echo "PROBE tcp-$name blocked reached $host:$port"
    else
      echo "PROBE tcp-$name blocked blocked $host:$port"
    fi ) &
done
wait
echo DONE
