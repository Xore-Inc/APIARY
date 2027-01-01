---
title: Run one decoy and find its first event
description: One web decoy and its events in Elasticsearch on one empty test machine.
---

## What you'll have at the end

A web decoy runs on a test machine, you send it one
request, and you find that request in Elasticsearch by its ID.

It is the data path only. **The dashboard and sign-in are not part of it**: they
cannot yet be set up on a new host from this repository. The same goes for the
other decoys, GeoIP data and public access.

```text
request -> web decoy -> enrichment worker -> Filebeat -> Elasticsearch
```

## What you need

| | |
|---|---|
| System | Ubuntu 26.04 LTS, fresh, x86-64, with `sudo`. Use a machine you can throw away. |
| CPU | 6 cores (what was tried) |
| Memory | 10 GB. Elasticsearch alone holds about 7 GB. |
| Disk | 30 GB free. About 7 GB were used on top of the system, 9 GB in all. |
| Network | Outgoing HTTPS, for packages and images |
| Time | about 20 minutes, more than half of it one build |

The decoy opens TCP port 19081 on **every** address of the machine. Run this
behind a firewall or on a private test network.

## Steps

### 1. Packages

```bash
sudo apt-get update
sudo apt-get install -y docker.io docker-buildx git openssl python3-yaml
sudo usermod -aG docker "$USER"
```

### 2. Host name

The stack files place services on a node called `supermicro`, so the test
machine needs that name.

```bash
sudo hostnamectl set-hostname supermicro
echo "127.0.1.1 supermicro" | sudo tee -a /etc/hosts
sudo systemctl restart docker
```

Log out and in again, so that the `docker` group applies.

### 3. Swarm and repository

```bash
docker swarm init --advertise-addr "$(hostname -I | awk '{print $1}')"
docker node update --label-add sensor=true supermicro
git clone https://github.com/Xore-Inc/APIARY.git
cd APIARY
```

All later commands run in the `APIARY` folder.

### 4. Check the profile

```bash
scripts/validate-deploy-profile.sh deploy-profiles/minimal-web.txt
```

It ends with exit code 0. The warning about `payload-analysis` is expected.
It checks the files in the repository, not your machine.

### 5. Build two images

The project's own images are not public, so build the two this page needs. The
second build takes 9 to 13 minutes on 6 cores.

```bash
docker build -t apiary/http-honeypot:local https://github.com/Xore-Inc/apiary-sensors.git#main:addons/http-honeypot/images/http-honeypot
docker build -t apiary/backend-service:local https://github.com/Xore-Inc/apiary-backend.git#main:backend-service
```

### 6. Certificates, passwords, folders

```bash
sudo python3 -I scripts/quickstart.py prepare
```

This makes a certificate authority and passwords for this machine only. They
stay in `/etc/apiary`.

### 7. Elasticsearch

```bash
python3 scripts/quickstart.py render elasticsearch --keep es |
  docker stack deploy -c - elasticsearch
until docker ps -q -f name=elasticsearch_es -f health=healthy | grep -q .; do sleep 5; done
sudo python3 -I scripts/es-security-provision.py --bootstrap-elastic
sudo python3 -I scripts/quickstart.py es-setup
```

The first command ends when the service is up, the loop when Elasticsearch
answers. `es-setup` prints one `404` line and a note about an Arkime template;
both are expected here. It ends with `elasticsearch-setup done`.

### 8. Decoy, enrichment worker, Filebeat

```bash
python3 scripts/quickstart.py render sensor-http --keep http \
  --image http=apiary/http-honeypot:local |
  docker stack deploy --resolve-image never -c - sensor-http
python3 scripts/quickstart.py render backend-workers --keep enrichment \
  --image enrichment=apiary/backend-service:local |
  docker stack deploy --resolve-image never -c - backend-workers
python3 scripts/quickstart.py render elk --keep filebeat |
  docker stack deploy -c - elk
until [ "$(docker service ls --format '{{.Replicas}}' | grep -c '^1/1')" = 4 ]; do sleep 5; done
docker service ls
```

The stack files of the decoy and the worker live in their
[module repositories](../MODULES.md); `render` fetches them from GitHub at the
commit this repository pins.

The loop ends when all four services show `1/1`, usually within a minute. Wait
for it: the enrichment worker does not pick up requests that arrived before it
started.

### 9. Send one request and find it

```bash
ID=qs-$(date +%s)
curl -sS --haproxy-protocol --haproxy-clientip 192.0.2.5 \
  "http://127.0.0.1:19081/?id=$ID" >/dev/null
sudo python3 -I scripts/quickstart.py find "$ID" --wait 180
```

The last command waits up to three minutes for the event. It prints the event
and ends with `found after ...` and exit code 0 if there is exactly one, from
this decoy and with the source address `192.0.2.5`. Otherwise it names what is
wrong and ends with exit code 1. This proves the path from the decoy to the
search, not the dashboard or the sign-in.

In a full installation, a relay in front of the decoy adds the PROXY header that
tells it the sender's address. Here `curl` adds it, with a documentation address.
Requests from a loopback address are not recorded.

## Remove it, and where to go next

Throw the test machine away. To only stop the services:

```bash
docker stack rm elk backend-workers sensor-http elasticsearch
```

How the parts of a full installation fit together:
[Architecture](../ARCHITECTURE.md). How updates are deployed there:
[Deploying the backend](../BACKEND-DEPLOY.md).
