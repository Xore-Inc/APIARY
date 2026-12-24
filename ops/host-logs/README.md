# Host sign-in, sudo and audit logs in Elasticsearch: plan

**Not deployed.** This folder holds the plan and the configuration.

| | |
|---|---|
| What | sshd, sudo, su and fail2ban from the journal; commands, account changes and sign-ins from the audit log |
| From | all four hosts, one Filebeat per host (`filebeat.yml`, `HOST_ROLE` names the host) |
| Where | data stream `host-logs-v1`, one shard, no replica |
| Kept | 90 days, like the sign-in events of the dashboard |
| Volume | measured over 24 hours: 63,000 sign-in and sudo records, about 77 MB as JSON. With the audit records at most 1 GB a week on disk; measure again in the first week |
| Write | user `apiary-host-logs`: `create_doc` on this stream only. A host can add records, not read, change or delete them |
| Read | role `apiary_host_logs_reader`, administrators only. The dashboard's roles do not get this index |

Before a record leaves the host, a value after `password`, `token`, `secret` or
`api key` in a command line is replaced.

## Order when it goes live

1. Merge `elasticsearch.json` into `ops/elasticsearch/security.json` and the setup
   step; create the policy, the template, the role and the user.
2. Add the audit rules the other hosts have to the public server.
3. Swarm nodes: a global service with the journal and the audit log mounted read
   only, on the search network, limits 0.25 CPU and 256 MB.
4. The backup host is no Swarm node: the same image under systemd. Its way to
   Elasticsearch has to be chosen first; it must not open a new port.
5. Check: a `sudo true` on each host is in the index within a minute; the write
   user gets 403 for a search and for a delete.
6. Alarm when a host has sent nothing for an hour.

Way back: remove the service; the hosts keep their own logs as today.
