# Darwin PF leaf adapter

This standalone adapter is for an administrator-managed, disposable host. Stock
macOS PF rules, including the Apple wildcard anchors, are unsupported. The app
does not set up PF, reload its root rules, or enable or disable it.

The administrator must reserve the fixed leaf `com.mistgate.killswitch` for
one writer and maintain a live root filter consisting solely of the unconditional
`anchor "com.mistgate.killswitch" all` call. The adapter rejects extra root
filter or translation rules, preexisting states, skipped interfaces, nested
anchors or tables in the leaf, and unknown command formats or diagnostics. It
requires access to the existing PF device. It checks those prerequisites and
leaf rules around each transaction; separate PF commands are not an atomic
snapshot of the administrator's configuration. A concurrent reload or disable,
other PF writers, and reboot are outside this contract. Do not use this adapter
as a protection guarantee in those environments.

- `HoldPF()` installs an IPv4/IPv6 block except for loopback. It starts from an empty
  leaf and does not adopt preexisting rules.
- `ConnectPF(utun, peers)` requires a verified hold and an existing utun. It
  additionally permits that utun and the nominated numeric TCP/UDP peers on
  their specified `enN` interfaces. These are stateless, symmetric remote
  IP/port exceptions, not per-process or per-socket permissions. No general
  DNS, LAN, or link maintenance exceptions are added. The caller must arrange
  address, routing and link reachability in advance; DHCP, IPv6 router and
  neighbor discovery, and physical path MTU signaling are not available under
  the policy. A verified installation does not establish peer reachability.
- `ReleasePF()` deliberately clears only the verified leaf. On failure, the
  last restrictive policy is left in place or a previously verified hold is
  restored. If recovery cannot be verified, the error reports protection
  unknown; do not interpret it as success. Process exit does not automatically
  remove PF rules. A restarted process refuses to overwrite a previous connected
  policy it cannot identify as its own; the administrator must arrange recovery.

PF command semantics: the installed Apple `pfctl(8)` and `pf.conf(5)` manuals.
Native parse-only checks do not verify kernel enforcement; live apply/readback
and packet-path verification require a separately authorized disposable host.
