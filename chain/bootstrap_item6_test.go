package main

// Item 6, half B: the bootstrap for a machine that has nothing.
//
// At base none of the functions, option types or error names below exist, so
// this file does not COMPILE -- that is the honest "fails first" statement for
// this half, not behavioural evidence. The behavioural probes are recorded in
// the report (the persistence line was removed and the config test failed; the
// identity refusal was removed and the corrupt-key test failed; the no-op path
// was changed to always write and the idempotency test failed).

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// Fixtures: a release directory (arena + arena-frost beside each other) and a
// fips binary that advertises rendezvous.

func bootstrapFixture(t *testing.T) (dir, arenaSrc, frostSrc, fipsBin string) {
	t.Helper()
	dir = t.TempDir()
	arenaSrc = filepath.Join(dir, "release", "arena")
	frostSrc = filepath.Join(dir, "release", "arena-frost")
	fipsBin = filepath.Join(dir, "release", "fips")
	for path, body := range map[string]string{
		arenaSrc: "#!/bin/true\n\x00arena-binary\n",
		frostSrc: "#!/bin/true\n\x00arena-frost-binary\n",
		fipsBin:  "\x00\x00a fips build with rendezvous\x00fips-overlay-v1\x00",
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return dir, arenaSrc, frostSrc, fipsBin
}

func newBootstrapOpts(t *testing.T) (bootstrapOpts, string) {
	t.Helper()
	dir, arenaSrc, frostSrc, fipsBin := bootstrapFixture(t)
	root := filepath.Join(dir, "opt", "arena")
	return bootstrapOpts{
		Root:       root,
		ConfigRoot: filepath.Join(root, "etc", "fips"),
		ArenaPath:  arenaSrc,
		FrostPath:  frostSrc,
		FIPSBinary: fipsBin,
		Relay:      defaultJoinRelay,
		Peers:      []string{"npub1z843rykk2ys5hdrm9kx03x5tgeqddkmcv5432g03prkxp4nclqzqw0n5u4"},
	}, root
}

type snapshotEntry struct {
	mode    fs.FileMode
	content string
	modTime time.Time
}

// snapshotTree records every file (not directory) under root, with its mode,
// content and mtime, so "a second run is a no-op" means the bytes AND the
// timestamps did not move.
func snapshotTree(t *testing.T, root string) map[string]snapshotEntry {
	t.Helper()
	out := map[string]snapshotEntry{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		body, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		out[rel] = snapshotEntry{mode: info.Mode().Perm(), content: string(body), modTime: info.ModTime()}
		return nil
	})
	if err != nil {
		t.Fatalf("snapshot %s: %v", root, err)
	}
	return out
}

func diffSnapshots(t *testing.T, before, after map[string]snapshotEntry) {
	t.Helper()
	for path, b := range before {
		a, ok := after[path]
		if !ok {
			t.Fatalf("%s disappeared", path)
		}
		if a.content != b.content {
			t.Fatalf("%s content changed", path)
		}
		if a.mode != b.mode {
			t.Fatalf("%s mode changed: %v -> %v", path, b.mode, a.mode)
		}
		if !a.modTime.Equal(b.modTime) {
			t.Fatalf("%s was rewritten (mtime moved %s -> %s)", path, b.modTime, a.modTime)
		}
	}
	for path := range after {
		if _, ok := before[path]; !ok {
			t.Fatalf("%s appeared", path)
		}
	}
}

// plantOldMtimes sets every file's mtime to a fixed, unmistakable past instant.
// The no-op test then cannot be satisfied by a rewrite that lands inside the
// filesystem's timestamp granularity: any write at all moves the mtime to now.
func plantOldMtimes(t *testing.T, root string) {
	t.Helper()
	old := time.Date(2001, 2, 3, 4, 5, 6, 0, time.UTC)
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		return os.Chtimes(path, old, old)
	})
	if err != nil {
		t.Fatalf("plant mtimes under %s: %v", root, err)
	}
}

// ---------------------------------------------------------------------------
// Acceptance 2 -- a fresh root bootstraps, with the shape the spec pins.

func TestItem6BootstrapFreshRootLaysOutAndPrintsTheNpub(t *testing.T) {
	opts, root := newBootstrapOpts(t)
	var out bytes.Buffer
	if err := runBootstrap(opts, &out); err != nil {
		t.Fatalf("runBootstrap: %v", err)
	}

	// arena and arena-frost BESIDE EACH OTHER in bin/, plus the config root.
	arena, err := os.ReadFile(filepath.Join(root, "bin", "arena"))
	if err != nil {
		t.Fatalf("arena is not laid out: %v", err)
	}
	frost, err := os.ReadFile(filepath.Join(root, "bin", "arena-frost"))
	if err != nil {
		t.Fatalf("arena-frost is not laid out beside arena: %v", err)
	}
	if string(arena) != "#!/bin/true\n\x00arena-binary\n" || string(frost) != "#!/bin/true\n\x00arena-frost-binary\n" {
		t.Fatalf("the binaries were not copied byte-for-byte")
	}
	for _, path := range []string{"fips.yaml", "fips.key", "fips.pub", "peers.allow"} {
		if _, err := os.Stat(filepath.Join(opts.ConfigRoot, path)); err != nil {
			t.Fatalf("%s is missing from the config root: %v", path, err)
		}
	}
	if info, err := os.Stat(filepath.Join(opts.ConfigRoot, "fips.d")); err != nil || !info.IsDir() {
		t.Fatalf("the fips.d drop-in directory is missing: %v", err)
	}

	// The identity is PERSISTENT and the key file is owner-only.
	keyInfo, err := os.Stat(filepath.Join(opts.ConfigRoot, "fips.key"))
	if err != nil {
		t.Fatal(err)
	}
	if keyInfo.Mode().Perm() != 0o600 {
		t.Fatalf("fips.key mode = %v, want 0600", keyInfo.Mode().Perm())
	}
	keyBody, _ := os.ReadFile(filepath.Join(opts.ConfigRoot, "fips.key"))
	pubBody, _ := os.ReadFile(filepath.Join(opts.ConfigRoot, "fips.pub"))
	sk, npub, err := decodeFIPSSecret(strings.TrimSpace(string(keyBody)))
	if err != nil {
		t.Fatalf("the generated fips.key is not an nsec FIPS loads: %v", err)
	}
	if strings.TrimSpace(string(pubBody)) != npub {
		t.Fatalf("fips.pub %q does not match the key's npub %q", strings.TrimSpace(string(pubBody)), npub)
	}
	if !strings.Contains(out.String(), npub) {
		t.Fatalf("the bootstrap did not print the npub the operator will exchange:\n%s", out.String())
	}
	if NostrPubkeyHex(sk) == "" {
		t.Fatalf("the generated key has no roster identity")
	}

	// The shape the spec pins, asserted on the bytes the daemon reads.
	cfg, err := os.ReadFile(filepath.Join(opts.ConfigRoot, "fips.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"identity:", "persistent: true",
		"rendezvous:", "nostr:", "enabled: true",
		"policy: configured_only", "app: \"fips-overlay-v1\"",
		"advert_relays:", defaultJoinRelay, "dm_relays:",
		"- npub: \"" + opts.Peers[0] + "\"",
		"via_nostr: true", "addr: \"nat\"",
	} {
		if !strings.Contains(string(cfg), want) {
			t.Fatalf("the generated config does not contain %q:\n%s", want, cfg)
		}
	}
	// A rendezvous config without `persistent: true` silently rotates the npub
	// on restart, and every ACL entry stops matching. It must be in the
	// identity block, not somewhere else in the file.
	identityAt := strings.Index(string(cfg), "identity:")
	persistAt := strings.Index(string(cfg), "persistent: true")
	if identityAt < 0 || persistAt < 0 || persistAt < identityAt || persistAt-identityAt > 80 {
		t.Fatalf("persistent: true is not inside the identity block:\n%s", cfg)
	}
}

// Acceptance 3 -- a second run is a no-op.
func TestItem6BootstrapSecondRunIsANoOp(t *testing.T) {
	opts, root := newBootstrapOpts(t)
	if err := runBootstrap(opts, &bytes.Buffer{}); err != nil {
		t.Fatalf("first run: %v", err)
	}
	plantOldMtimes(t, root)
	before := snapshotTree(t, root)
	var out bytes.Buffer
	if err := runBootstrap(opts, &out); err != nil {
		t.Fatalf("second run: %v", err)
	}
	diffSnapshots(t, before, snapshotTree(t, root))
	if !strings.Contains(out.String(), "unchanged") {
		t.Fatalf("the second run does not report the files as unchanged:\n%s", out.String())
	}
	// A rewrite would print a second, "created"/"updated" line for the same
	// path. That is the deterministic form of "no-op": the labels say the
	// command did not write, and the planted mtimes prove it.
	if strings.Contains(out.String(), "created") || strings.Contains(out.String(), "updated") {
		t.Fatalf("the second run wrote files it reported as unchanged:\n%s", out.String())
	}
}

// Acceptance 3 -- --dry-run writes nothing, including on a root that does not
// exist yet.
func TestItem6BootstrapDryRunWritesNothing(t *testing.T) {
	opts, root := newBootstrapOpts(t)
	var out bytes.Buffer
	opts.DryRun = true
	if err := runBootstrap(opts, &out); err != nil {
		t.Fatalf("dry run on a fresh root: %v", err)
	}
	if _, err := os.Stat(root); !os.IsNotExist(err) {
		t.Fatalf("a dry run created %s", root)
	}
	if !strings.Contains(out.String(), "would create") {
		t.Fatalf("the dry run does not report what it would do:\n%s", out.String())
	}
	if strings.Contains(out.String(), npubPrefix) {
		t.Fatalf("a fresh dry run invented an npub it did not write:\n%s", out.String())
	}

	// On an existing root the dry run prints the existing npub (the one the
	// operator will exchange) and changes no byte.
	opts.DryRun = false
	if err := runBootstrap(opts, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	plantOldMtimes(t, root)
	before := snapshotTree(t, root)
	pub, _ := os.ReadFile(filepath.Join(opts.ConfigRoot, "fips.pub"))
	opts.DryRun = true
	out.Reset()
	if err := runBootstrap(opts, &out); err != nil {
		t.Fatalf("dry run on an existing root: %v", err)
	}
	diffSnapshots(t, before, snapshotTree(t, root))
	if !strings.Contains(out.String(), strings.TrimSpace(string(pub))) {
		t.Fatalf("the dry run does not print the existing npub:\n%s", out.String())
	}
}

const npubPrefix = "npub1"

// ---------------------------------------------------------------------------
// The refusals: each by name, each leaving the refused file untouched.

func TestItem6BootstrapRefusesAMissingArenaFrostAndWritesNothing(t *testing.T) {
	opts, root := newBootstrapOpts(t)
	opts.FrostPath = filepath.Join(t.TempDir(), "not-there")
	err := runBootstrap(opts, &bytes.Buffer{})
	if !errors.Is(err, ErrBootstrapMissingArenaFrost) {
		t.Fatalf("missing arena-frost: err = %v, want %v", err, ErrBootstrapMissingArenaFrost)
	}
	if _, statErr := os.Stat(root); !os.IsNotExist(statErr) {
		t.Fatalf("a refused bootstrap created %s", root)
	}
}

func TestItem6BootstrapRefusesACorruptIdentityAndLeavesItUntouched(t *testing.T) {
	opts, _ := newBootstrapOpts(t)
	if err := os.MkdirAll(opts.ConfigRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	const corrupt = "nsec1thisisnotavalidkey\n"
	keyPath := filepath.Join(opts.ConfigRoot, "fips.key")
	if err := os.WriteFile(keyPath, []byte(corrupt), 0o600); err != nil {
		t.Fatal(err)
	}
	err := runBootstrap(opts, &bytes.Buffer{})
	if !errors.Is(err, ErrBootstrapIdentityUnreadable) {
		t.Fatalf("a corrupt identity: err = %v, want %v", err, ErrBootstrapIdentityUnreadable)
	}
	after, _ := os.ReadFile(keyPath)
	if string(after) != corrupt {
		t.Fatalf("the bootstrap replaced an identity it could not read: %q", after)
	}
}

func TestItem6BootstrapRefusesConfigDriftAndOnlyForceReplacesIt(t *testing.T) {
	opts, _ := newBootstrapOpts(t)
	if err := runBootstrap(opts, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(opts.ConfigRoot, "fips.yaml")
	body, _ := os.ReadFile(cfgPath)
	const edit = "\n# an operator's local change\n"
	if err := os.WriteFile(cfgPath, append(append([]byte(nil), body...), edit...), 0o600); err != nil {
		t.Fatal(err)
	}
	edited, _ := os.ReadFile(cfgPath)

	err := runBootstrap(opts, &bytes.Buffer{})
	if !errors.Is(err, ErrBootstrapConfigDrift) {
		t.Fatalf("an edited config: err = %v, want %v", err, ErrBootstrapConfigDrift)
	}
	after, _ := os.ReadFile(cfgPath)
	if string(after) != string(edited) {
		t.Fatalf("a refused bootstrap rewrote the operator's config")
	}

	opts.Force = true
	if err := runBootstrap(opts, &bytes.Buffer{}); err != nil {
		t.Fatalf("bootstrap -force: %v", err)
	}
	after, _ = os.ReadFile(cfgPath)
	if strings.Contains(string(after), "an operator's local change") {
		t.Fatalf("-force did not replace the drifted config")
	}
	if string(after) != string(body) {
		t.Fatalf("-force produced a different config than the canonical one")
	}
}

func TestItem6BootstrapRefusesABadPeerNpub(t *testing.T) {
	opts, _ := newBootstrapOpts(t)
	opts.Peers = []string{"npub1notarealkey"}
	err := runBootstrap(opts, &bytes.Buffer{})
	if !errors.Is(err, ErrBootstrapBadPeer) {
		t.Fatalf("a malformed peer npub: err = %v, want %v", err, ErrBootstrapBadPeer)
	}
}

func TestItem6BootstrapRefusesAFIPSBuildWithoutRendezvous(t *testing.T) {
	opts, _ := newBootstrapOpts(t)
	noRendezvous := filepath.Join(t.TempDir(), "fips")
	if err := os.WriteFile(noRendezvous, []byte("\x00no such overlay string here\x00"), 0o755); err != nil {
		t.Fatal(err)
	}
	opts.FIPSBinary = noRendezvous
	err := runBootstrap(opts, &bytes.Buffer{})
	if !errors.Is(err, ErrBootstrapNoRendezvous) {
		t.Fatalf("a fips build without rendezvous: err = %v, want %v", err, ErrBootstrapNoRendezvous)
	}
}

func TestItem6BootstrapRefusesARootThatIsAFile(t *testing.T) {
	opts, root := newBootstrapOpts(t)
	if err := os.MkdirAll(filepath.Dir(root), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(root, []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := runBootstrap(opts, &bytes.Buffer{})
	if !errors.Is(err, ErrBootstrapRootUnusable) {
		t.Fatalf("-root is a file: err = %v, want %v", err, ErrBootstrapRootUnusable)
	}
}

// ---------------------------------------------------------------------------
// The retraction, tested at three peers: the format is CometBFT's own
// comma-separated id@host:port, and the reader is CometBFT's parser.

func TestItem6ThreePeerListRoundTripsThroughWriterAndReader(t *testing.T) {
	ids := []string{
		strings.Repeat("a1", 20),
		strings.Repeat("b2", 20),
		strings.Repeat("c3", 20),
		strings.Repeat("d4", 20),
	}
	// The writer `arena init` uses and the reader `arena node` hands to
	// CometBFT, at three peers (the census's live shape) and at four.
	for _, peers := range [][]string{
		{ids[0] + "@127.0.0.1:26656", ids[1] + "@127.0.0.1:26666", ids[2] + "@127.0.0.1:26676"},
		{ids[0] + "@127.0.0.1:26656", ids[1] + "@127.0.0.1:26666", ids[2] + "@127.0.0.1:26676", ids[3] + "@127.0.0.1:26686"},
	} {
		written := formatPersistentPeers(peers)
		if strings.Count(written, "@") != len(peers) {
			t.Fatalf("the writer produced %q for %d peers", written, len(peers))
		}
		if strings.Contains(written, ";") || strings.Contains(written, " ") {
			t.Fatalf("the writer did not produce CometBFT's comma-separated form: %q", written)
		}
		parsed, err := parsePersistentPeersText(written)
		if err != nil {
			t.Fatalf("the reader refused the writer's own output %q: %v", written, err)
		}
		if len(parsed) != len(peers) {
			t.Fatalf("round trip of %d peers produced %d", len(peers), len(parsed))
		}
		for i, na := range parsed {
			if !strings.HasPrefix(peers[i], string(na.ID)+"@") {
				t.Fatalf("peer %d id = %s, want the written %q", i, na.ID, peers[i])
			}
			if got := fmt.Sprintf("%s:%d", na.IP.String(), na.Port); !strings.HasSuffix(peers[i], got) {
				t.Fatalf("peer %d address = %s, want the written %q", i, got, peers[i])
			}
		}
		// And on disk, through the exact pair the node uses: a file the writer
		// fills, read back and handed to nodeConfig.
		home := t.TempDir()
		if err := os.WriteFile(filepath.Join(home, "peers.txt"), []byte(written), 0o600); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(filepath.Join(home, "peers.txt"))
		if err != nil {
			t.Fatal(err)
		}
		if got := nodeConfig(home, 0, string(raw), "127.0.0.1:26656", "127.0.0.1:26657").P2P.PersistentPeers; got != written {
			t.Fatalf("nodeConfig dropped or altered the peer list: %q", got)
		}
	}
}

func TestItem6PersistentPeersReaderRefusesAGarbledEntry(t *testing.T) {
	_, err := parsePersistentPeersText(strings.Repeat("a1", 20) + "@127.0.0.1:26656,not-an-address")
	if err == nil {
		t.Fatalf("the reader accepted a garbled peer list")
	}
}

// The bootstrap's own fips.key is the exact shape FIPS writes: an nsec string
// and its npub. This asserts our encoder against the one format the daemon
// reads (the probe against the installed binary is in the report).
func TestItem6BootstrapIdentityIsTheShapeFIPSLoads(t *testing.T) {
	sk, err := newFIPSKey()
	if err != nil {
		t.Fatal(err)
	}
	secret, npub, err := encodeFIPSIdentity(sk)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(secret, "nsec1") || !strings.HasPrefix(npub, npubPrefix) {
		t.Fatalf("identity is %q / %q, want nsec1…/npub1…", secret, npub)
	}
	back, npubBack, err := decodeFIPSSecret(secret)
	if err != nil {
		t.Fatalf("our own nsec does not decode: %v", err)
	}
	if npubBack != npub || !bytes.Equal(back.Serialize(), sk.Serialize()) {
		t.Fatalf("identity round trip changed the key")
	}
	// The npub is the x-only key in bech32, which is what the request and the
	// ACL step exchange.
	raw := sk.PubKey().SerializeCompressed()[1:]
	if hex.EncodeToString(raw) == "" || npub == "" {
		t.Fatalf("empty identity")
	}
}
