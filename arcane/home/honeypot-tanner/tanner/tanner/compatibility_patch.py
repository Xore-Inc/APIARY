"""Small compatibility fixes for the pinned TANNER 0.6 source."""

from pathlib import Path

helper = Path("/opt/tanner/tanner/utils/aiodocker_helper.py")
text = helper.read_text()
constructor = "        self.docker_client = aiodocker.Docker()\n"
lazy_constructor = "        self.docker_client = None\n"
if constructor not in text:
    raise SystemExit("unexpected AIODocker constructor layout")
text = text.replace(constructor, lazy_constructor, 1)

setup_method = "    async def setup_host_image(self, remote_path=None, tag=None):\n"
lazy_method = """    async def get_docker_client(self):
        # Recent aiohttp versions require connectors to be constructed from
        # inside a running event loop. TANNER creates this helper at startup.
        if self.docker_client is None:
            self.docker_client = aiodocker.Docker()
        return self.docker_client

    async def setup_host_image(self, remote_path=None, tag=None):
"""
if setup_method not in text:
    raise SystemExit("unexpected setup_host_image layout")
text = text.replace(setup_method, lazy_method, 1)
text = text.replace("self.docker_client.images", "(await self.get_docker_client()).images")
text = text.replace("self.docker_client.containers", "(await self.get_docker_client()).containers")
text = text.replace(
    ".containers.get(container=container_name)", ".containers.get(container_id=container_name)"
)
text = text.replace(
    '        config = {"Cmd": cmd, "Image": image}\n',
    '        config = {"Cmd": cmd or ["sh", "-c", "true"], "Image": image}\n',
    1,
)
text = text.replace(
    "except (aiodocker.exceptions.DockerError or aiodocker.exceptions.DockerContainerError)",
    "except (aiodocker.exceptions.DockerError, aiodocker.exceptions.DockerContainerError)",
)

old = """            if remote_path and tag is not None:
                params = {"tag": tag, "remote": remote_path}
                await (await self.get_docker_client()).images.build(**params)
"""
new = """            if remote_path and tag is not None:
                # The isolated sandbox is pre-seeded and has no internet
                # egress. Reuse that image instead of rebuilding a remote
                # Dockerfile for every template-injection request.
                images = await (await self.get_docker_client()).images.list(filter=tag)
                if not images:
                    params = {"tag": tag, "remote": remote_path}
                    await (await self.get_docker_client()).images.build(**params)
"""
if old not in text:
    raise SystemExit("unexpected aiodocker_helper.py layout")
helper.write_text(text.replace(old, new))

# TANNER uses aioredis 2's connection factory, but two call sites still pass
# the per-command encoding argument removed by aioredis 2. Decode is already
# enabled for the client globally in redis_client.py.
for relative in ("sessions/session_analyzer.py", "dorks_manager.py"):
    target = Path("/opt/tanner/tanner") / relative
    source = target.read_text()
    source = source.replace(', encoding="utf-8"', "")
    target.write_text(source)

# #3941 B6: Python 3.15 and the newest dependencies.
#
# 1. aioredis is dead (last release 2021) and does not import on Python
#    3.11+ (its TimeoutError subclasses both asyncio.TimeoutError and
#    builtins.TimeoutError, which became the same class). Its 2.x API was a
#    port of redis-py's asyncio client, which redis-py ships as
#    redis.asyncio, with the same from_url, commands and exception names.
#    aioredis.exceptions.X is spelled redis.asyncio.X there.
package = Path("/opt/tanner/tanner")
swapped = 0
for target in package.rglob("*.py"):
    source = target.read_text()
    if "import aioredis" not in source:
        continue
    source = source.replace("import aioredis\n", "import redis.asyncio as aioredis\n")
    source = source.replace("aioredis.exceptions.", "aioredis.")
    target.write_text(source)
    swapped += 1
if swapped < 5:
    raise SystemExit(f"expected at least 5 aioredis importers, patched {swapped}")

# 1b. #4278: dorks_manager still speaks aioredis 1.x's transaction API
#    (redis_client.multi() returning futures that are awaited afterwards).
#    redis.asyncio's client has no multi(): a transaction is
#    client.pipeline(transaction=True) whose execute() returns the replies in
#    order, so GET /dorks answered 500 ("'Redis' object has no attribute
#    'multi'"). smembers() also returns a set there, which random.sample()
#    refuses since Python 3.11, and the sample size can exceed a short
#    population (an empty dork set raised ValueError), so the sampling is
#    rewritten to clamp it.
dorks = package / "dorks_manager.py"
source = dorks.read_text()
for old, new in (
    (
        """            transaction = redis_client.multi()
            dorks_exist = transaction.exists(self.dorks_key)
            user_dorks_exist = transaction.exists(self.user_dorks_key)

            await transaction.execute()
""",
        """            transaction = redis_client.pipeline(transaction=True)
            transaction.exists(self.dorks_key)
            transaction.exists(self.user_dorks_key)
            dorks_existed, user_dorks_existed = await transaction.execute()
""",
    ),
    (
        """            dorks_existed = await dorks_exist
            user_dorks_existed = await user_dorks_exist

""",
        "",
    ),
    (
        """            transaction = redis_client.multi()
            dorks = transaction.smembers(self.dorks_key)
            user_dorks = transaction.smembers(self.user_dorks_key)

            await transaction.execute()
""",
        """            transaction = redis_client.pipeline(transaction=True)
            transaction.smembers(self.dorks_key)
            transaction.smembers(self.user_dorks_key)
            dorks, user_dorks = await transaction.execute()
""",
    ),
    (
        """            dorks = await dorks
            user_dorks = await user_dorks
            chosen_dorks.extend(random.sample(dorks, random.randint(math.floor(0.5 * max_dorks), max_dorks)))
            try:
                if max_dorks > len(user_dorks):
                    max_dorks = len(user_dorks)
                chosen_dorks.extend(random.sample(user_dorks, random.randint(math.floor(0.5 * max_dorks), max_dorks)))
            except TypeError:
                pass
            return chosen_dorks
""",
        """            dorks = sorted(dorks)
            user_dorks = sorted(user_dorks)
            chosen_dorks.extend(
                random.sample(dorks, min(len(dorks), random.randint(math.floor(0.5 * max_dorks), max_dorks)))
            )
            max_dorks = min(max_dorks, len(user_dorks))
            chosen_dorks.extend(random.sample(user_dorks, random.randint(math.floor(0.5 * max_dorks), max_dorks)))
            return chosen_dorks
""",
    ),
):
    if source.count(old) != 1:
        raise SystemExit("unexpected dorks_manager.py layout")
    source = source.replace(old, new, 1)
dorks.write_text(source)

# 2. Since Python 3.14, asyncio.get_event_loop() raises when no loop is set.
#    TANNER builds its emulators (which capture get_event_loop()) before it
#    starts, then hands the app to web.run_app, which since aiohttp 3.9
#    makes a new loop of its own unless given one. Set one loop at the top
#    of each entry script and pass that same loop to run_app, so everything
#    runs on the loop the emulators captured (what aiohttp 3.8 did
#    implicitly).
for script in ("tanner", "tannerapi", "tannerweb"):
    target = Path("/opt/tanner/bin") / script
    source = target.read_text()
    needle = "def main():\n"
    if source.count(needle) != 1:
        raise SystemExit(f"unexpected main() layout in bin/{script}")
    source = source.replace(
        needle,
        needle + "    import asyncio\n\n    asyncio.set_event_loop(asyncio.new_event_loop())\n",
        1,
    )
    target.write_text(source)
for relative in ("server.py", "api/server.py", "web/server.py"):
    target = package / relative
    source = target.read_text()
    if (
        source.count("        loop = asyncio.get_event_loop()\n") != 1
        or source.count("web.run_app(") != 1
    ):
        raise SystemExit(f"unexpected start() layout in {relative}")
    head, tail = source.split("web.run_app(", 1)
    call, rest = tail.split("\n", 1)
    if not call.endswith(")"):
        raise SystemExit(f"unexpected run_app call in {relative}")
    source = head + "web.run_app(" + call[:-1] + ", loop=loop)\n" + rest
    target.write_text(source)

# 3. requirements.txt: upstream pins that predate current Python. docker<2.6
#    is never imported (the sandbox goes through aiodocker); aioredis is
#    replaced above; pylibinjection is built from source in the Dockerfile
#    (its 2014 sdist ships Cython C for Python <= 3.10); MarkupSafe<2.1 and
#    mimesis<3 are lifted to their current releases, whose APIs TANNER's
#    calls (Person(locale), username/email/password, Text().text) still
#    match. Every other line already floats to the newest release.
requirements = Path("/opt/tanner/requirements.txt")
drop = {"docker<2.6", "aioredis", "pylibinjection"}
lift = {
    "mimesis<3.0.0": "mimesis",
    "MarkupSafe<2.1.0": "MarkupSafe",
    "aiohttp-jinja2==1.5.1": "aiohttp-jinja2",
}
lines = []
for line in requirements.read_text().splitlines():
    entry = line.strip()
    if entry in drop:
        drop.discard(entry)
        continue
    if entry in lift:
        lines.append(lift.pop(entry))
        continue
    lines.append(entry)
if drop or lift:
    raise SystemExit(f"requirements.txt no longer has {sorted(drop | set(lift))}")
requirements.write_text("\n".join(lines) + "\n")
