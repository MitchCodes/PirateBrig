# SSH starter rules: systemd, Docker and Kubernetes

**Most owners no longer need these.** Since ADR 043 an SSH connection in strict mode can offer typed systemd, Docker, Kubernetes, system-resource and file operations with off, allow or review per class (CONNECTIONS.md), which covers what these patterns were for and is easier to get right. The patterns below remain for `ssh_exec` and for connections that stay in standard mode.

Copy-paste rules for an SSH connection's **Allow** and **Deny** lists (one rule per line). They give an agent monitoring and restart access to systemd services, Docker containers and a Kubernetes cluster, and nothing else.

These are suggestions. They were checked against the rule syntax (a case matrix of listed, unlisted and blocked commands, and no rule matching a program that runs other programs) with a Python regex check. They were not run against a real server by the broker's own engine, and no SSH host was contacted. Read the notes at the end before using them.

## How rules work (short version)

- The agent sends a command as separate words. The broker joins them into one string, quoting any word with unusual characters, and matches **the whole string** against each rule.
- A command that matches a **Deny** rule is refused. A command that matches an **Allow** rule runs at once. Anything else needs your approval.
- An agent cannot add `; other-command`, `&&`, `|`, `$(...)` or redirects to an allowed command, because those characters get quoted into one inert word and do not match.
- Every rule starts with an optional `/usr/bin/` or `/usr/local/bin/`, so it also works when the connection is in strict mode (which needs a full program path). Remove that prefix if you do not use strict mode.
- No rule uses `.*` for the part after a program name. Every open part is a narrow word pattern.

## Allow: systemd

```allow
(/usr/local/bin/|/usr/bin/)?systemctl (status|is-active|is-enabled|is-failed)( --no-pager| --full| -l)*( [A-Za-z0-9][A-Za-z0-9_.@:-]*){1,8}( --no-pager| --full| -l)*
(/usr/local/bin/|/usr/bin/)?systemctl (list-units|list-unit-files|list-timers|list-sockets)( --no-pager| --full| --all| --failed| --state=[a-z,-]+| --type=[a-z,]+)*
(/usr/local/bin/|/usr/bin/)?systemctl (start|stop|restart|reload|try-restart|reload-or-restart) [A-Za-z0-9][A-Za-z0-9_@:-]*(\.service)?
(/usr/local/bin/|/usr/bin/)?journalctl( --no-pager| -r| -x| -e| -b| -k| -q| -o (short|short-iso|cat|json)| -n [0-9]{1,5}| -p [a-z0-9]{1,9}| -u [A-Za-z0-9][A-Za-z0-9_.@:-]*| --since ('[A-Za-z0-9][A-Za-z0-9 :.+-]{0,39}'|[A-Za-z0-9][A-Za-z0-9:.+-]{0,39})| --until ('[A-Za-z0-9][A-Za-z0-9 :.+-]{0,39}'|[A-Za-z0-9][A-Za-z0-9:.+-]{0,39}))*
```

Not allowed by these rules: `enable`, `disable`, `mask`, `edit`, `daemon-reload`, `-H`/`--host`, `journalctl -f` (follows forever), `--file`, `-D`/`--directory` and `--root`.

## Allow: Docker (information, logs, stop, start, restart)

```allow
(/usr/local/bin/|/usr/bin/)?docker (ps|container ls|images|image ls)( -a| --all| -q| -s| --size| --no-trunc| --filter [a-z]+=[A-Za-z0-9][A-Za-z0-9_.:-]*| --format '[^']{1,200}')*
(/usr/local/bin/|/usr/bin/)?docker (info|version|system df|volume ls|network ls)( --format '[^']{1,200}')?
(/usr/local/bin/|/usr/bin/)?docker stats --no-stream( --no-trunc)?( [A-Za-z0-9][A-Za-z0-9_.-]*)*
(/usr/local/bin/|/usr/bin/)?docker (port|top|diff) [A-Za-z0-9][A-Za-z0-9_.-]*
(/usr/local/bin/|/usr/bin/)?docker logs( --tail [0-9]{1,5}| --since [0-9]{1,4}[smh]| -t| --timestamps)* [A-Za-z0-9][A-Za-z0-9_.-]*( --tail [0-9]{1,5}| --since [0-9]{1,4}[smh]| -t| --timestamps)*
(/usr/local/bin/|/usr/bin/)?docker (start|stop|restart)( -t [0-9]{1,4})? [A-Za-z0-9][A-Za-z0-9_.-]*
```

Not allowed: `exec`, `run`, `rm`, `kill`, `cp`, `build`, `logs -f`, `inspect`, `system prune`, `-H` and anything with several container names.

Optional, add only if you accept that it can print a container's environment variables, which often hold secrets:

```allow
(/usr/local/bin/|/usr/bin/)?docker inspect [A-Za-z0-9][A-Za-z0-9_.-]*( --format '[^']{1,200}')?
```

## Allow: Kubernetes (read, plus restart and scale of workloads)

Use these on an account whose kubeconfig is limited by Kubernetes RBAC (see the notes).

```allow
(/usr/local/bin/|/usr/bin/)?kubectl get (pods?|po|deployments?|deploy|replicasets|rs|statefulsets|sts|daemonsets|ds|jobs|cronjobs|services|svc|endpoints|ingress|ingresses|ing)( [A-Za-z0-9][A-Za-z0-9_.-]*)?( -A| --all-namespaces| -n [A-Za-z0-9][A-Za-z0-9_.-]*| --namespace [A-Za-z0-9][A-Za-z0-9_.-]*| -o (wide|name)| --show-labels| -l [A-Za-z0-9][A-Za-z0-9_.,=!/-]*| --selector [A-Za-z0-9][A-Za-z0-9_.,=!/-]*)*
(/usr/local/bin/|/usr/bin/)?kubectl get (nodes?|events|namespaces|ns|pv|pvc|hpa)( [A-Za-z0-9][A-Za-z0-9_.-]*)?( -A| --all-namespaces| -n [A-Za-z0-9][A-Za-z0-9_.-]*| --namespace [A-Za-z0-9][A-Za-z0-9_.-]*| -o (wide|name)| --show-labels| -l [A-Za-z0-9][A-Za-z0-9_.,=!/-]*| --selector [A-Za-z0-9][A-Za-z0-9_.,=!/-]*)*
(/usr/local/bin/|/usr/bin/)?kubectl describe (pods?|po|deployments?|deploy|statefulsets|sts|daemonsets|ds|nodes?|services|svc|jobs|cronjobs|ingress|ing)( [A-Za-z0-9][A-Za-z0-9_.-]*)?( -n [A-Za-z0-9][A-Za-z0-9_.-]*| --namespace [A-Za-z0-9][A-Za-z0-9_.-]*)*
(/usr/local/bin/|/usr/bin/)?kubectl logs( -c [A-Za-z0-9][A-Za-z0-9_.-]*| --container [A-Za-z0-9][A-Za-z0-9_.-]*| -n [A-Za-z0-9][A-Za-z0-9_.-]*| --namespace [A-Za-z0-9][A-Za-z0-9_.-]*| --tail=[0-9]{1,5}| --since=[0-9]{1,4}[smh]| -p| --previous| --timestamps)* ([a-z]+/)?[A-Za-z0-9][A-Za-z0-9_.-]*
(/usr/local/bin/|/usr/bin/)?kubectl logs ([a-z]+/)?[A-Za-z0-9][A-Za-z0-9_.-]*( -c [A-Za-z0-9][A-Za-z0-9_.-]*| --container [A-Za-z0-9][A-Za-z0-9_.-]*| -n [A-Za-z0-9][A-Za-z0-9_.-]*| --namespace [A-Za-z0-9][A-Za-z0-9_.-]*| --tail=[0-9]{1,5}| --since=[0-9]{1,4}[smh]| -p| --previous| --timestamps)+
(/usr/local/bin/|/usr/bin/)?kubectl top (pods?|po|nodes?)( -A| --all-namespaces| -n [A-Za-z0-9][A-Za-z0-9_.-]*| --namespace [A-Za-z0-9][A-Za-z0-9_.-]*| -l [A-Za-z0-9][A-Za-z0-9_.,=!/-]*)*
(/usr/local/bin/|/usr/bin/)?kubectl (version( --client)?|cluster-info|api-resources)
(/usr/local/bin/|/usr/bin/)?kubectl delete (pods?|po) [A-Za-z0-9][A-Za-z0-9_.-]*( -n [A-Za-z0-9][A-Za-z0-9_.-]*| --namespace [A-Za-z0-9][A-Za-z0-9_.-]*)*
(/usr/local/bin/|/usr/bin/)?kubectl rollout (restart|status) (deployments?|deploy|statefulsets?|sts|daemonsets?|ds)[ /][A-Za-z0-9][A-Za-z0-9_.-]*( -n [A-Za-z0-9][A-Za-z0-9_.-]*| --namespace [A-Za-z0-9][A-Za-z0-9_.-]*)*
(/usr/local/bin/|/usr/bin/)?kubectl scale (deployments?|deploy|statefulsets?|sts)[ /][A-Za-z0-9][A-Za-z0-9_.-]*( -n [A-Za-z0-9][A-Za-z0-9_.-]*| --namespace [A-Za-z0-9][A-Za-z0-9_.-]*| --replicas=[0-9]{1,2})*
```

"Stopping and starting pods" works as: `kubectl delete pod NAME` (the controller starts a replacement), `kubectl rollout restart deployment NAME`, and `kubectl scale deployment NAME --replicas=0` or `--replicas=N` (up to 99).

Deliberately not allowed: `secrets` and `configmaps`, `-o yaml` and `-o json` (they print secrets and annotations), `-f`, `-w`, `exec`, `apply`, `edit`, `cp`, `port-forward`, `run`, `drain`, `--force`, `--all`, `--kubeconfig` and `--context`.

## Deny rules (add these as well)

```deny
(/usr/local/bin/|/usr/bin/)?systemctl( .*)? (systemd-)?(poweroff|reboot|halt|kexec|suspend|hibernate|hybrid-sleep|suspend-then-hibernate|rescue|emergency|shutdown|default|isolate)(\.service|\.target)?( .*)?
(/usr/local/bin/|/usr/bin/)?systemctl (stop|restart|try-restart|reload-or-restart) (ssh|sshd|networking|NetworkManager|systemd-networkd|dbus|systemd-logind)(\.service)?
(/usr/local/bin/|/usr/bin/)?kubectl (delete|scale|rollout) .*(-n|--namespace) kube-(system|public|node-lease)( .*)?
```

The first stops the agent powering off or rebooting the host. The second protects the services that keep you connected. The third keeps the agent out of Kubernetes system namespaces. Deny rules are checked first and always win. The `.*` in them is safe because a deny rule can only refuse.

## Notes

1. **Narrow the restart rule if you can.** `systemctl restart NAME` is allowed for any service name. To limit it to a few services, replace `[A-Za-z0-9][A-Za-z0-9_@:-]*(\.service)?` in the third systemd rule with `(nginx|redis|myapp)(\.service)?`. The same works for the Docker `start|stop|restart` rule.
2. **Kubernetes access follows the SSH user's kubeconfig.** These rules limit which `kubectl` commands run, not what the account may do in the cluster. Give the SSH account a service account limited by RBAC, and allow `get`, `list`, `watch` and the few write verbs you want. The Kubernetes connector is the better fit if you want the broker to hold that credential and enforce namespaces itself.
3. **`kubectl describe` and `docker inspect` can show environment values.** `describe` is allowed; `inspect` is optional for that reason.
4. **Output is untrusted.** Logs can contain secrets or text written to mislead an agent. Treat what comes back as data.
5. **Docker Compose is not covered.** `docker compose` can start new containers and mount anything, so it is left out. Add narrow rules for specific commands (for example `docker compose -f /srv/app/compose.yml ps`) if you need them.
6. **Do not add `acknowledgeRisky`.** None of these rules should trigger it. If the connection form says a rule allows a program that can run other programs, you changed a rule so that a word is no longer narrow.
7. **Approvals and "remember".** Anything outside these rules still goes to you for approval. When you approve, you can use the pattern scope to choose which words stay open (see ADR 041).
