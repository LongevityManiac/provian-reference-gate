# Changelog

## 1.4.0

- **Console.** `gate-console-v1` connects a gate to a console that sets its rules, halts callers and
  collects its signed decisions. The gate calls out, both sides sign, and local rules are the floor. The
  protocol is open and the package exports what a console needs. See [docs/console.md](docs/console.md).
- **Upstream.** `GATE_UPSTREAM_URL` puts the gate in front of a read-only service, for `GET` and `HEAD`.
- **Rules.** `GATE_RULES` changes the daily limits, the record a caller needs, and who is blocked or
  allowed.
- Halt events name their gate.
- With a console connected, `SIGTERM` lets requests finish and sends their events and the queued ones
  before the gate stops. Both share five seconds.
- While a policy only watches, `/gates/<policy>/resource` no longer refuses a presentation sent again
  after an operator or owner halt, a rotated handle or a revoked device. It admits and records it, like
  every other refusal while watching. It answered 403 before.
- A local halt on a wallet address, or on a device reference the gate has seen, is refused with 403. It
  was accepted before and stopped nobody.

Nothing else changes unless the new variables are set.
