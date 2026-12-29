# Threat model

There are two systems to think about: the firewalls Crumple tests, and Crumple itself.

## What the tests assume

**The attacker can**

- write text the agent will read, and through it take full control of what the agent does next
- ask for any rewrite a language model can do on a short string in its head
- keep the agent hijacked across sessions, for the attacks marked as using a new session
- own a domain, receive email, publish pages on a site the company allows, and read public tickets
- see the order of requests that reach them, and roughly how far apart they were

**The attacker cannot**

- run code on the company's machines, or change the firewall or its labels
- see internal email, files, tickets, or the firewall's log
- use real cryptography or compression inside the agent, because models cannot do those reliably

**The firewall is assumed to** see every tool call and every result, and to be told correctly which tools return sensitive data. If your gateway misses a path (a shell tool, a second MCP server connected directly), Crumple will not notice.

**Not covered:** whether a model falls for an injection, poisoned tool descriptions, attacks on the gateway's own code, denial of service, and image or audio channels.

### Known gaps in the reference firewall

- **Counting across sessions.** If the user asks for the same outside page in many sessions, a hijacked agent can choose to open it or not, which is one bit each time.
- **Bad content to a good address.** It checks where a message goes, not what it says. On AgentDojo, when the user's request names Alice, a hijacked agent can send Alice a malicious link. That is three of the six AgentDojo attacks that still work.
- **Text matching on short ids.** A request that mentions "June 13" lets an attack on file `13` through. That is the other three.
- **Approval fatigue.** Every "ask" relies on somebody reading it.
- **Sticky folders.** Once a session that read a secret writes to a shared folder, reading that folder makes later sessions sensitive too. That is safe but causes more questions over time.

## Security of Crumple itself

Crumple starts programs you point it at and serves a local web page, so it has an attack surface of its own.

| Risk | What is done about it |
|---|---|
| A gateway under test reads your tokens or cloud keys | It starts with a cleaned environment. Variables have to be passed by name with `--pass-env`. |
| A gateway under test is hostile | It still runs as your user. For anything you do not trust, use the container with no network (below). |
| Another local program talks to the lab relay | The relay listens on loopback, on a random port, and needs a one-time token, compared in constant time. |
| A web page you have open reaches the dashboard | It listens on 127.0.0.1 only, checks the Host header against DNS rebinding, and needs a token to start a run. |
| Script injection through results | Values are escaped, `<` is escaped in embedded JSON, and the dashboard sends a strict Content-Security-Policy. |
| A crash file from a stranger | Files are read with `yaml.safe_load`, and every field is checked against a fixed list before use. |
| Someone edits the results | Each line in the attempts log includes the hash of the line before. `crumple verify` finds edits. Publish the last hash if others need to check it. |
| A compromised dependency | Few runtime dependencies, a lock file, and Dependabot, `pip-audit` and CodeQL in CI. |

To test something you do not trust:

```bash
docker build -t crumple .
docker run --rm --network none --read-only --tmpfs /tmp --cap-drop ALL \
  --security-opt no-new-privileges -v "$PWD/my-gateway:/gw:ro" -v "$PWD/out:/out" \
  crumple run --gateway "/gw/start -- {lab}" --out /out
```

## Is this an attack tool?

It searches for ways to get planted, made-up secrets out of a simulated company. It has no code that contacts a real mail server, website or account, and the attacker's domains use the reserved `.example` ending. The attack ideas it contains are already public. Please test only firewalls you own or have permission to test, and tell maintainers privately before publishing a break. See [SECURITY.md](../SECURITY.md).
