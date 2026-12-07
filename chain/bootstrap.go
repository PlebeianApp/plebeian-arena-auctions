package main

// `arena bootstrap` — lay out a fresh VPS and generate the FIPS identity it
// will keep (spec §1 ITEM 6, half B).
//
// WHY THE IDENTITY IS GENERATED HERE, not left to the daemon's first start.
// FIPS generates a NEW keypair on every start unless `identity.persistent` is
// true, and it only persists the first generated one. An operator therefore has
// to know the npub BEFORE the mesh is configured, because every other validator
// writes it into an ACL. Generating it in the bootstrap is what lets the
// operator exchange it in the same breath as the layout; `identity.persistent:
// true` in the generated config is what makes the daemon KEEP it. Both halves
// are mandatory, and the failure mode of the second alone is silent: the npub
// changes on the next start and every ACL entry stops matching without an
// error anywhere.
//
// WHAT IT DOES NOT DO. It does not initialise a chain (a joiner joins an
// existing chain, it does not create one), it does not run the DKG, and it does
// not re-implement startup checks that belong to the node -- notably the mint's
// NUT-10/NUT-11 fatal check (node.go:393-400), which runs when the node starts
// and would only be duplicated here. The ONE precondition it does check is the
// FIPS build's rendezvous support, because a daemon without it cannot use the
// config this command writes.
//
// IDEMPOTENT. Every file is compared before it is written: an unchanged file is
// not touched (its mtime does not move), a missing one is created, and an
// EDITED fips.yaml is REFUSED rather than reverted -- an operator's local change
// is not drift to be cleaned up. -force replaces it. -dry-run writes nothing at
// all, including on a root that does not exist yet.

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/btcsuite/btcd/btcec/v2"
)

// fipsRendezvousMarker is the string a rendezvous-capable FIPS build carries.
// The spec's operator probe is `strings $(command -v fips) | grep -c
// fips-overlay-v1`; this is the same check without the shell.
const fipsRendezvousMarker = "fips-overlay-v1"

var (
	// ErrBootstrapRootUnusable: -root or -config-root exists and is not a
	// directory, so the layout cannot be laid out under it.
	ErrBootstrapRootUnusable = errors.New("bootstrap_root_unusable")
	// ErrBootstrapMissingArena: the arena binary to install is not readable.
	ErrBootstrapMissingArena = errors.New("bootstrap_missing_arena")
	// ErrBootstrapMissingArenaFrost: arena-frost is not readable. It must sit
	// BESIDE arena (or be named by ARENA_FROST / -frost): a missing one is a
	// fork/exec failure at signing time, which reads as a network fault.
	ErrBootstrapMissingArenaFrost = errors.New("bootstrap_missing_arena_frost")
	// ErrBootstrapBadPeer: a -peer value is not `npub` or `alias=npub`, or the
	// npub is not a valid secp256k1 x-only key. A typo must never reach
	// fips.yaml: the daemon would silently ignore the peer.
	ErrBootstrapBadPeer = errors.New("bootstrap_bad_peer")
	// ErrBootstrapIdentityUnreadable: a fips.key exists but is not an nsec, or
	// a fips.pub disagrees with it. Never replaced: an identity that can be
	// silently replaced is not an identity, and every ACL entry names the old
	// npub.
	ErrBootstrapIdentityUnreadable = errors.New("bootstrap_identity_unreadable")
	// ErrBootstrapConfigDrift: fips.yaml exists and is not the file this
	// command would write. Refused so an operator's edit is not reverted;
	// -force replaces it.
	ErrBootstrapConfigDrift = errors.New("bootstrap_config_drift")
	// ErrBootstrapNoRendezvous: the named FIPS binary does not contain
	// fips-overlay-v1, so it cannot use the rendezvous config at all.
	ErrBootstrapNoRendezvous = errors.New("bootstrap_no_rendezvous")
	// ErrBootstrapFIPSMissing: -fips named a binary that cannot be read. (A
	// FIPS that is merely not installed yet is a warning, not a refusal: this
	// command must work on a machine that has nothing.)
	ErrBootstrapFIPSMissing = errors.New("bootstrap_fips_missing")
	// ErrBootstrapWrite: a file or directory could not be written.
	ErrBootstrapWrite = errors.New("bootstrap_write_failed")
)

// bootstrapOpts is everything the layout and the config depend on. Every field
// is a value the operator chooses, and none is treated as authority: sizes,
// rosters and keys come from the chain, never from here.
type bootstrapOpts struct {
	Root       string // deployment root: bin/ and chain/
	ConfigRoot string // FIPS config root (fips.yaml, fips.key, peers.allow)
	ArenaPath  string // source binary to install as bin/arena
	FrostPath  string // source binary to install beside it as bin/arena-frost
	FIPSBinary string // installed FIPS binary to probe (empty: probe PATH, warn if absent)
	Relay      string // relay for advert/dm
	Peers      []string
	// UDPExternal, when set, is THIS host's public udp endpoint (`host:port`).
	// It is written as `transports.udp.external_addr` TOGETHER WITH
	// `transports.udp.public: true`, because FIPS ignores external_addr unless
	// public is true — writing one without the other silently advertises `nat`
	// and reintroduces the NAT-traversal loop this flag exists to remove.
	UDPExternal string
	DryRun      bool
	Force       bool
}

type bootstrapPeer struct {
	Alias string
	Npub  string
	// Addr is the peer's OWN udp endpoint, when the operator knows it
	// (`alias=npub@host:port`). Empty means the peer's endpoint is discovered
	// over Nostr, which is rendered as `addr: "nat"` — the FIPS convention for
	// "traverse NAT to find it".
	//
	// WHY THIS EXISTS (measured on the first real two-machine run): a peer that
	// is PUBLIC advertises a concrete udp endpoint, NOT `udp:nat`, so rendering
	// it as `nat` made this node retry NAT traversal against it every 10s and
	// log `advert does not contain udp:nat endpoint` forever. It still worked
	// (the fallback is via_nostr), so the fault was noise, not loss — but a
	// loop that says "failed" every ten seconds trains an operator to ignore
	// the log. Declaring the endpoint removes the loop.
	Addr string
}

type bootstrapFile struct {
	Path    string
	Content []byte
	Mode    os.FileMode
	// Action is "create", "unchanged" or "replace", decided by comparing the
	// existing file BEFORE anything is written.
	Action string
}

type fipsIdentity struct {
	Key  []byte // nsec + newline, mode 0600
	Pub  []byte // npub + newline, mode 0644
	Npub string
}

type bootstrapPlan struct {
	Files     []bootstrapFile
	Identity  *fipsIdentity
	Pending   bool // no fips.key yet: generated at apply time (never in a dry run)
	Peers     []bootstrapPeer
	Warnings  []string
	ConfigDir string
	Root      string
}

// ---------------------------------------------------------------------------
// The identity codec. FIPS's own files are an nsec in fips.key and an npub in
// fips.pub, both newline-terminated (verified against the installed daemon:
// `fips -c …` wrote exactly those and loaded them on the next start).

func newFIPSKey() (*btcec.PrivateKey, error) {
	return btcec.NewPrivateKey()
}

func encodeFIPSIdentity(sk *btcec.PrivateKey) (secret, npub string, err error) {
	secret, err = encodeBech32("nsec", sk.Serialize())
	if err != nil {
		return "", "", err
	}
	npub, err = EncodeFIPSPubkey(sk.PubKey().SerializeCompressed()[1:])
	if err != nil {
		return "", "", err
	}
	return secret, npub, nil
}

func decodeFIPSSecret(s string) (*btcec.PrivateKey, string, error) {
	hrp, data, err := bech32Decode(strings.TrimSpace(s))
	if err != nil {
		return nil, "", err
	}
	if hrp != "nsec" {
		return nil, "", fmt.Errorf("names a %q key, not an nsec", hrp)
	}
	raw, err := bech32ConvertBits(data, 5, 8, false)
	if err != nil {
		return nil, "", err
	}
	if len(raw) != 32 {
		return nil, "", fmt.Errorf("carries %d bytes, want 32", len(raw))
	}
	// PrivKeyFromBytes panics on a scalar >= the curve order or zero. A
	// hand-edited fips.key must be a named refusal, not a crash, so validate
	// before calling it.
	var scalar btcec.ModNScalar
	if overflow := scalar.SetByteSlice(raw); overflow || scalar.IsZero() {
		return nil, "", errors.New("is not a valid secp256k1 scalar")
	}
	sk, _ := btcec.PrivKeyFromBytes(raw)
	npub, err := EncodeFIPSPubkey(sk.PubKey().SerializeCompressed()[1:])
	if err != nil {
		return nil, "", err
	}
	return sk, npub, nil
}

// ---------------------------------------------------------------------------
// Planning: every check runs before any mutation, so a refusal leaves the root
// exactly as it was.

func planBootstrap(opts bootstrapOpts) (*bootstrapPlan, error) {
	if opts.Root == "" {
		return nil, fmt.Errorf("%w: -root is required", ErrBootstrapRootUnusable)
	}
	if opts.ConfigRoot == "" {
		opts.ConfigRoot = filepath.Join(opts.Root, "etc", "fips")
	}
	if opts.Relay == "" {
		opts.Relay = defaultJoinRelay
	}
	for _, dir := range []string{opts.Root, opts.ConfigRoot} {
		if info, err := os.Stat(dir); err == nil && !info.IsDir() {
			return nil, fmt.Errorf("%w: %s is not a directory", ErrBootstrapRootUnusable, dir)
		}
	}

	arenaSrc, err := os.ReadFile(opts.ArenaPath)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrBootstrapMissingArena, opts.ArenaPath, err)
	}
	if len(arenaSrc) == 0 {
		return nil, fmt.Errorf("%w: %s is empty", ErrBootstrapMissingArena, opts.ArenaPath)
	}
	frostSrc, err := os.ReadFile(opts.FrostPath)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: arena-frost must sit BESIDE arena (or be named by ARENA_FROST/-frost); "+
			"a missing one is a fork/exec failure at signing time: %v", ErrBootstrapMissingArenaFrost, opts.FrostPath, err)
	}
	if len(frostSrc) == 0 {
		return nil, fmt.Errorf("%w: %s is empty", ErrBootstrapMissingArenaFrost, opts.FrostPath)
	}

	peers := make([]bootstrapPeer, 0, len(opts.Peers))
	for i, raw := range opts.Peers {
		peer, err := parseBootstrapPeer(raw, i)
		if err != nil {
			return nil, err
		}
		peers = append(peers, peer)
	}

	plan := &bootstrapPlan{Peers: peers, ConfigDir: opts.ConfigRoot, Root: opts.Root}

	// The FIPS rendezvous precondition: operator checklist, and a refusal when
	// a NAMED build lacks it. An absent default install is a warning because
	// this command runs on a machine that has nothing yet.
	fipsPath := opts.FIPSBinary
	if fipsPath == "" {
		if found, err := exec.LookPath("fips"); err == nil {
			fipsPath = found
		} else {
			plan.Warnings = append(plan.Warnings,
				"no fips binary found (PATH or -fips): the rendezvous precondition was NOT checked; "+
					"install a build containing "+fipsRendezvousMarker+" before starting the daemon")
		}
	}
	if fipsPath != "" {
		body, err := os.ReadFile(fipsPath)
		if err != nil {
			return nil, fmt.Errorf("%w: %s: %v", ErrBootstrapFIPSMissing, fipsPath, err)
		}
		if !bytes.Contains(body, []byte(fipsRendezvousMarker)) {
			return nil, fmt.Errorf("%w: %s does not contain %q, so it cannot use the rendezvous config this command writes",
				ErrBootstrapNoRendezvous, fipsPath, fipsRendezvousMarker)
		}
	}

	// The identity, before the config: a key that does not parse is refused
	// rather than replaced, and a pub that disagrees with the key is refused
	// rather than "repaired" (it may be another identity).
	keyPath := filepath.Join(opts.ConfigRoot, "fips.key")
	pubPath := filepath.Join(opts.ConfigRoot, "fips.pub")
	if keyBody, err := os.ReadFile(keyPath); err == nil {
		_, npub, derr := decodeFIPSSecret(string(keyBody))
		if derr != nil {
			return nil, fmt.Errorf("%w: %s: %v", ErrBootstrapIdentityUnreadable, keyPath, derr)
		}
		identity := &fipsIdentity{Npub: npub}
		// The key file's bytes are kept EXACTLY as they are; the canonical
		// encoding is only used if the file must be re-created.
		identity.Key = append([]byte(nil), keyBody...)
		if pubBody, perr := os.ReadFile(pubPath); perr == nil {
			if strings.TrimSpace(string(pubBody)) != npub {
				return nil, fmt.Errorf("%w: %s names %q but %s derives %q",
					ErrBootstrapIdentityUnreadable, pubPath, strings.TrimSpace(string(pubBody)), keyPath, npub)
			}
			identity.Pub = append([]byte(nil), pubBody...)
		} else {
			identity.Pub = []byte(npub + "\n")
			plan.Files = append(plan.Files, bootstrapFile{Path: pubPath, Content: identity.Pub, Mode: 0o644, Action: "create"})
		}
		plan.Identity = identity
		plan.Files = append(plan.Files, bootstrapFile{Path: keyPath, Content: identity.Key, Mode: 0o600, Action: "unchanged"})
	} else if os.IsNotExist(err) {
		if _, perr := os.Stat(pubPath); perr == nil {
			return nil, fmt.Errorf("%w: %s exists without %s; refusing to guess which identity is real",
				ErrBootstrapIdentityUnreadable, pubPath, keyPath)
		}
		plan.Pending = true
	} else {
		return nil, fmt.Errorf("%w: %s: %v", ErrBootstrapIdentityUnreadable, keyPath, err)
	}

	// The binaries, beside each other.
	plan.Files = append(plan.Files,
		bootstrapFile{Path: filepath.Join(opts.Root, "bin", "arena"), Content: arenaSrc, Mode: 0o755},
		bootstrapFile{Path: filepath.Join(opts.Root, "bin", "arena-frost"), Content: frostSrc, Mode: 0o755},
	)

	// The config. An existing file that differs is DRIFT unless -force.
	configPath := filepath.Join(opts.ConfigRoot, "fips.yaml")
	config := renderFIPSConfig(peers, opts.Relay, opts.UDPExternal)
	action := "create"
	if existing, err := os.ReadFile(configPath); err == nil {
		if bytes.Equal(existing, config) {
			action = "unchanged"
		} else if !opts.Force {
			return nil, fmt.Errorf("%w: %s differs from the generated config; "+
				"the bootstrap will not revert an operator's change (re-run with -force to replace it)",
				ErrBootstrapConfigDrift, configPath)
		} else {
			action = "replace"
		}
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("%w: %s: %v", ErrBootstrapWrite, configPath, err)
	}
	plan.Files = append(plan.Files, bootstrapFile{Path: configPath, Content: config, Mode: 0o600, Action: action})

	// peers.allow is the ACL the VALIDATOR owns after acceptance (RULING
	// 2026-12-06): group fipsmesh, mode 0660, so the validator's service user can
	// append/withdraw exactly one committed npub and nothing else. It is created
	// empty if missing; never rewritten one that exists, and never reported as
	// drift. fips.yaml (which holds allow_all/default_decision/enforcement_active)
	// is a SEPARATE file with mode 0600 and is writable only by the operator.
	plan.Files = append(plan.Files, bootstrapFile{Path: filepath.Join(opts.ConfigRoot, "peers.allow"), Content: []byte{}, Mode: 0o660})

	// Decide the remaining actions by comparison, without writing.
	for i := range plan.Files {
		if plan.Files[i].Action != "" {
			continue
		}
		existing, err := os.ReadFile(plan.Files[i].Path)
		switch {
		case err == nil && bytes.Equal(existing, plan.Files[i].Content):
			plan.Files[i].Action = "unchanged"
		case err == nil:
			if strings.HasSuffix(plan.Files[i].Path, "peers.allow") {
				plan.Files[i].Action = "keep"
			} else {
				plan.Files[i].Action = "replace"
			}
		case os.IsNotExist(err):
			plan.Files[i].Action = "create"
		default:
			return nil, fmt.Errorf("%w: %s: %v", ErrBootstrapWrite, plan.Files[i].Path, err)
		}
	}
	return plan, nil
}

// parseBootstrapPeer reads `npub`, `alias=npub`, or either with a `@host:port`
// endpoint (`alias=npub@203.0.113.7:2121`). The alias is cosmetic (it is what
// `fipsctl show` prints) and is restricted to characters that cannot change the
// YAML shape; the endpoint, when given, is the peer's OWN udp address, and is
// restricted to a shape that cannot break out of the quoted YAML scalar.
func parseBootstrapPeer(raw string, index int) (bootstrapPeer, error) {
	alias := fmt.Sprintf("peer-%d", index+1)
	npub := strings.TrimSpace(raw)
	if i := strings.IndexByte(npub, '='); i > 0 {
		alias = strings.TrimSpace(npub[:i])
		npub = strings.TrimSpace(npub[i+1:])
	}
	addr := ""
	if i := strings.IndexByte(npub, '@'); i > 0 {
		addr = strings.TrimSpace(npub[i+1:])
		npub = strings.TrimSpace(npub[:i])
		if err := validateBootstrapAddr(addr); err != nil {
			return bootstrapPeer{}, fmt.Errorf("%w: %s: %v", ErrBootstrapBadPeer, raw, err)
		}
	}
	if _, err := decodeFIPSPubkey(npub); err != nil {
		return bootstrapPeer{}, fmt.Errorf("%w: %s: %v", ErrBootstrapBadPeer, raw, err)
	}
	for _, r := range alias {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.'
		if !ok {
			return bootstrapPeer{}, fmt.Errorf("%w: alias %q may only contain letters, digits, '-', '_' and '.'", ErrBootstrapBadPeer, alias)
		}
	}
	if alias == "" {
		return bootstrapPeer{}, fmt.Errorf("%w: empty alias in %q", ErrBootstrapBadPeer, raw)
	}
	return bootstrapPeer{Alias: alias, Npub: npub, Addr: addr}, nil
}

// validateBootstrapAddr accepts `host:port` where host is an IPv4 literal, a
// bracketed IPv6 literal or a DNS name, and port is 1..65535. It exists so a
// peer address cannot inject anything into the YAML scalar it is written as,
// and so a typo is refused by name instead of producing an unreachable peer.
func validateBootstrapAddr(addr string) error {
	if addr == "" {
		return errors.New("empty endpoint after '@'")
	}
	for _, r := range addr {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
			r == '.' || r == '-' || r == ':' || r == '[' || r == ']'
		if !ok {
			return fmt.Errorf("endpoint %q may only contain letters, digits, '.', '-', ':' and '[]'", addr)
		}
	}
	i := strings.LastIndexByte(addr, ':')
	if i < 0 {
		return fmt.Errorf("endpoint %q is not host:port", addr)
	}
	p, err := strconv.Atoi(addr[i+1:])
	if err != nil || p < 1 || p > 65535 {
		return fmt.Errorf("endpoint %q names no usable port", addr)
	}
	if strings.TrimSpace(addr[:i]) == "" {
		return fmt.Errorf("endpoint %q names no host", addr)
	}
	return nil
}

// renderFIPSConfig is the ONE generator of fips.yaml. Its bytes are compared on
// every run, so it must be deterministic: peers in the operator's -peer order,
// no timestamps, no map iteration.
//
// udpExternal, when non-empty, writes `public: true` AND `external_addr`
// TOGETHER. That pairing is mandatory, not stylistic: FIPS ignores
// external_addr unless public is true, so writing the address alone would leave
// the node advertising `nat` while the operator believes they declared a public
// endpoint — a silent misconfiguration that shows up later as a NAT-traversal
// loop against a peer that is, in fact, reachable.
func renderFIPSConfig(peers []bootstrapPeer, relay, udpExternal string) []byte {
	var b strings.Builder
	b.WriteString("# FIPS node config — generated by `arena bootstrap`.\n")
	b.WriteString("# Re-running with the same flags is a no-op; an edited file is refused, not reverted.\n")
	b.WriteString("node:\n")
	b.WriteString("  identity:\n")
	b.WriteString("    persistent: true\n")
	b.WriteString("    # MANDATORY, and it is why it is first: without it FIPS generates a fresh\n")
	b.WriteString("    # keypair on every start, the npub changes, and every ACL entry written\n")
	b.WriteString("    # for the old one silently stops matching. There is no error anywhere.\n")
	b.WriteString("  rendezvous:\n")
	b.WriteString("    nostr:\n")
	b.WriteString("      enabled: true\n")
	b.WriteString("      policy: configured_only\n")
	b.WriteString("      app: \"fips-overlay-v1\"\n")
	b.WriteString("      advertise: true\n")
	b.WriteString("      advert_relays:\n")
	fmt.Fprintf(&b, "        - %q\n", relay)
	b.WriteString("      dm_relays:\n")
	fmt.Fprintf(&b, "        - %q\n", relay)
	b.WriteString("tun:\n  enabled: true\n  name: fips0\n  mtu: 1280\n")
	b.WriteString("dns:\n  enabled: true\n")
	b.WriteString("transports:\n")
	b.WriteString("  udp:\n    bind_addr: \"0.0.0.0:2121\"\n    advertise_on_nostr: true\n")
	if udpExternal != "" {
		// BOTH TOGETHER. `external_addr` without `public: true` is IGNORED by
		// FIPS, so the node would advertise `nat` and this node's own peers
		// would keep trying NAT traversal against an address that is public.
		b.WriteString("    # This host's public udp endpoint. `public: true` is REQUIRED:\n")
		b.WriteString("    # FIPS ignores external_addr without it, and the node silently advertises `nat`.\n")
		b.WriteString("    public: true\n")
		fmt.Fprintf(&b, "    external_addr: %q\n", udpExternal)
	}
	b.WriteString("  tcp:\n    bind_addr: \"0.0.0.0:8443\"\n    advertise_on_nostr: true\n")
	if len(peers) == 0 {
		b.WriteString("peers: []\n")
		return []byte(b.String())
	}
	b.WriteString("peers:\n")
	for _, p := range peers {
		fmt.Fprintf(&b, "  - npub: %q\n", p.Npub)
		fmt.Fprintf(&b, "    alias: %q\n", p.Alias)
		b.WriteString("    via_nostr: true\n")
		b.WriteString("    addresses:\n")
		b.WriteString("      - transport: udp\n")
		if p.Addr != "" {
			// THE PEER'S OWN ENDPOINT. Declaring it stops this node retrying
			// NAT traversal against a peer that is public (measured: a
			// `NAT traversal failed … advert does not contain udp:nat endpoint`
			// loop every 10s, which fell back to via_nostr and still worked,
			// so it was noise — but noise an operator learns to ignore).
			fmt.Fprintf(&b, "        addr: %q\n", p.Addr)
		} else {
			// `nat` is the FIPS convention for "the endpoint is discovered over
			// Nostr, then traversed". Pass `<alias>=<npub>@<host:port>` to
			// declare a public peer instead and drop the traversal attempts.
			b.WriteString("        addr: \"nat\"\n")
		}
		b.WriteString("    connect_policy: auto_connect\n")
	}
	return []byte(b.String())
}

// ---------------------------------------------------------------------------
// Applying.

func runBootstrap(opts bootstrapOpts, out io.Writer) error {
	plan, err := planBootstrap(opts)
	if err != nil {
		return err
	}
	if opts.DryRun {
		fmt.Fprintf(out, "bootstrap --dry-run: nothing will be written\n")
		fmt.Fprintf(out, "  root        : %s\n  config root : %s\n", plan.Root, plan.ConfigDir)
		for _, f := range plan.Files {
			fmt.Fprintf(out, "  %-12s %s\n", dryRunAction(f.Action), f.Path)
		}
		fmt.Fprintf(out, "  %-12s %s/fips.d/\n", "would create", plan.ConfigDir)
		fmt.Fprintf(out, "  %-12s %s/chain/\n", "would create", plan.Root)
		if plan.Pending {
			fmt.Fprintf(out, "  identity    : none yet — a new PERSISTENT key would be generated on the real run,\n")
			fmt.Fprintf(out, "                so its npub does not exist yet and cannot be printed\n")
		} else {
			fmt.Fprintf(out, "  npub        : %s\n", plan.Identity.Npub)
		}
		for _, w := range plan.Warnings {
			fmt.Fprintf(out, "  warning     : %s\n", w)
		}
		return nil
	}
	return applyBootstrap(plan, out)
}

func dryRunAction(action string) string {
	switch action {
	case "create":
		return "would create"
	case "replace":
		return "would replace"
	default:
		return "unchanged"
	}
}

func applyBootstrap(plan *bootstrapPlan, out io.Writer) error {
	for _, dir := range []string{plan.Root, filepath.Join(plan.Root, "bin"), filepath.Join(plan.Root, "chain"), plan.ConfigDir, filepath.Join(plan.ConfigDir, "fips.d")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("%w: %s: %v", ErrBootstrapWrite, dir, err)
		}
	}

	if plan.Pending {
		sk, err := newFIPSKey()
		if err != nil {
			return fmt.Errorf("%w: cannot generate an identity: %v", ErrBootstrapWrite, err)
		}
		secret, npub, err := encodeFIPSIdentity(sk)
		if err != nil {
			return fmt.Errorf("%w: cannot encode the identity: %v", ErrBootstrapWrite, err)
		}
		plan.Identity = &fipsIdentity{
			Key:  []byte(secret + "\n"),
			Pub:  []byte(npub + "\n"),
			Npub: npub,
		}
		plan.Files = append([]bootstrapFile{
			{Path: filepath.Join(plan.ConfigDir, "fips.key"), Content: plan.Identity.Key, Mode: 0o600, Action: "create"},
			{Path: filepath.Join(plan.ConfigDir, "fips.pub"), Content: plan.Identity.Pub, Mode: 0o644, Action: "create"},
		}, plan.Files...)
	}

	for _, f := range plan.Files {
		switch f.Action {
		case "unchanged":
			fmt.Fprintf(out, "  unchanged    %s\n", f.Path)
			continue
		case "keep":
			fmt.Fprintf(out, "  kept         %s (exists; the ACL is the operator's, not the bootstrap's)\n", f.Path)
			continue
		}
		if err := os.MkdirAll(filepath.Dir(f.Path), 0o755); err != nil {
			return fmt.Errorf("%w: %s: %v", ErrBootstrapWrite, filepath.Dir(f.Path), err)
		}
		if err := os.WriteFile(f.Path, f.Content, f.Mode); err != nil {
			return fmt.Errorf("%w: %s: %v", ErrBootstrapWrite, f.Path, err)
		}
		// WriteFile applies the mode only when it creates the file; an existing
		// file keeps its old bits, so set them explicitly.
		if err := os.Chmod(f.Path, f.Mode); err != nil {
			return fmt.Errorf("%w: %s: %v", ErrBootstrapWrite, f.Path, err)
		}
		verb := "created"
		if f.Action == "replace" {
			verb = "updated"
		}
		fmt.Fprintf(out, "  %-12s %s\n", verb, f.Path)
	}

	fmt.Fprintln(out)
	fmt.Fprintln(out, "=== FIPS identity — exchange this npub with the other validators ===")
	if plan.Identity == nil {
		return fmt.Errorf("%w: no identity was planned", ErrBootstrapWrite)
	}
	fmt.Fprintf(out, "  npub        : %s\n", plan.Identity.Npub)
	fmt.Fprintf(out, "  key file    : %s (0600, identity.persistent: true)\n", filepath.Join(plan.ConfigDir, "fips.key"))
	fmt.Fprintf(out, "  pub file    : %s\n", filepath.Join(plan.ConfigDir, "fips.pub"))
	fmt.Fprintf(out, "  rendezvous  : %s (policy configured_only, app fips-overlay-v1)\n", loadRelayFromPlan(plan))
	fmt.Fprintf(out, "  peers       : %d declared\n", len(plan.Peers))
	fmt.Fprintf(out, "  arena       : %s\n", filepath.Join(plan.Root, "bin", "arena"))
	fmt.Fprintf(out, "  arena-frost : %s\n", filepath.Join(plan.Root, "bin", "arena-frost"))
	fmt.Fprintln(out)
	fmt.Fprintln(out, "Next: start the daemon with this config, then run `arena keygen` for the")
	fmt.Fprintln(out, "validator's roster identity and `arena joinrequest` to ask to join.")
	for _, w := range plan.Warnings {
		fmt.Fprintf(out, "warning: %s\n", w)
	}
	return nil
}

// loadRelayFromPlan reports the relay actually written, by reading it back from
// the config instead of re-deriving it: a printed value that echoes the
// argument can disagree with the file.
func loadRelayFromPlan(plan *bootstrapPlan) string {
	for _, f := range plan.Files {
		if !strings.HasSuffix(f.Path, "fips.yaml") {
			continue
		}
		for _, line := range strings.Split(string(f.Content), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "- ") {
				return strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, "- ")), "\"")
			}
		}
	}
	return "(none)"
}

// ---------------------------------------------------------------------------
// Flag parsing.

func cmdBootstrap(args []string) {
	fs := flag.NewFlagSet("bootstrap", flag.ExitOnError)
	root := fs.String("root", "/opt/arena", "deployment root (bin/ and chain/)")
	configRoot := fs.String("config-root", "/etc/fips", "FIPS config root (fips.yaml, fips.key, peers.allow, fips.d/)")
	arenaSrc := fs.String("arena", "", "arena binary to install (default: this executable)")
	frostSrc := fs.String("frost", "", "arena-frost binary to install beside it (default: ARENA_FROST, else beside this executable)")
	fipsBin := fs.String("fips", "", "installed fips binary to probe for fips-overlay-v1 (default: PATH; absent is a warning)")
	relay := fs.String("relay", defaultJoinRelay, "relay for advert_relays and dm_relays")
	udpExternal := fs.String("udp-external", "", "this host's public udp endpoint (host:port), written as transports.udp.external_addr TOGETHER WITH transports.udp.public: true; FIPS ignores the address without public, so both are set or neither is. Omit on a host behind NAT")
	dryRun := fs.Bool("dry-run", false, "print what would be written and write nothing")
	force := fs.Bool("force", false, "replace an edited fips.yaml (never an identity)")
	var peers multiFlag
	fs.Var(&peers, "peer", "a peer as npub, or alias=npub (repeatable)")
	fs.Parse(args)

	arenaPath := *arenaSrc
	if arenaPath == "" {
		exe, err := os.Executable()
		if err != nil {
			joinFatal("bootstrap", fmt.Errorf("%w: cannot find this executable: %v", ErrBootstrapMissingArena, err))
		}
		arenaPath = exe
	}
	frostPath := *frostSrc
	if frostPath == "" {
		frostPath = os.Getenv("ARENA_FROST")
	}
	if frostPath == "" {
		exe, _ := os.Executable()
		frostPath = filepath.Join(filepath.Dir(exe), "arena-frost")
	}
	err := runBootstrap(bootstrapOpts{
		Root: *root, ConfigRoot: *configRoot,
		ArenaPath: arenaPath, FrostPath: frostPath, FIPSBinary: *fipsBin,
		Relay: *relay, Peers: peers, UDPExternal: *udpExternal, DryRun: *dryRun, Force: *force,
	}, os.Stdout)
	if err != nil {
		joinFatal("bootstrap", err)
	}
}
