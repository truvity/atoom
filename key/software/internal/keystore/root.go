package keystore

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"syscall"

	"github.com/truvity/atoom/key/purpose"
)

// The lab root: driver (b) of record 0048, a versioned AES-256 root key set in a file of the state directory, for development and lab
// hosts only (record 0049). Its key set is as copyable as any key file of this store: whoever reads the state directory reads the root.
//
// The file. <purpose>.root, mode 0600, owned by the driver's user, a regular file and no link, as a key file: the line rootMagic, then
// one record for each version, oldest first: the version (four octets, big-endian, 1 for the first and one more for each next) and its
// 32-octet AES-256 key. AddRootVersion makes it and adds to it; nothing else writes it. A version is never removed or changed, so a blob
// made under any version keeps opening.
//
// The blob. One octet blobFormat, the version (four octets, big-endian), a random 32-octet salt, the 12-octet nonce, and the AES-256-GCM
// ciphertext with its tag. The key of AES-GCM is HKDF-SHA384 of the version's key, with the salt as its salt and, as its info, rootInfo,
// the version and the canonical context (Context); the canonical context is the associated data of AES-GCM as well. A blob opens only
// under the version, the salt and the context it was made with: another context, another root, a changed blob are refused alike
// (ErrBlob). A new blob is made under the newest version.
const (
	ROOT          = purpose.ROOT                           // a symmetric root key of the root layer (record 0048)
	rootExt       = ".root"                                // the root key set file of a ROOT purpose
	rootMagic     = "atoom key/software root key set v1\n" // the first line of a root key set file
	rootKeyLen    = 32                                     // AES-256
	rootRecordLen = 4 + rootKeyLen                         // a version and its key
	// MaxRootVersions is the most versions a root key set holds: a rotation a day for close to three years.
	MaxRootVersions = 1000
	maxRootFile     = len(rootMagic) + MaxRootVersions*rootRecordLen
	blobFormat      = 0x01
	saltLen         = 32
	nonceLen        = 12
	tagLen          = 16
	blobHeaderLen   = 1 + 4 + saltLen + nonceLen
	rootInfo        = "atoom key/software root v1"        // the start of the HKDF info of every subkey
	rootKeyIDLabel  = "atoom key/software root key_id v1" // the HMAC message that names a root key set
)

// ErrBlob is a blob that does not open under the root and the context: another context, another root, a version the root does not have,
// a changed blob or one that is not a blob of this store. The store does not say which.
var ErrBlob = errors.New("keystore: the blob does not open under this root and this context")

// rootSet is the root key set of a ROOT purpose, as read at Open; it is never written after.
type rootSet struct {
	versions [][]byte // the key of version i+1
	keyID    string   // the key_id of the root: the same for every version, so that a blob made before a rotation names the same root
}

// newest is the newest version and its key.
func (r *rootSet) newest() (uint32, []byte) {
	return uint32(len(r.versions)), r.versions[len(r.versions)-1] //nolint:gosec // at most MaxRootVersions
}

// Context is the canonical encoding of an encryption context of the port: one byte string for one context. The five keys come in a fixed
// order, domain, installation, scope, purpose and generation (in decimal, as the KMS driver writes it), each key and each value preceded
// by its length in four octets, big-endian, so that no two contexts have the same encoding. The caller has checked the context
// (purpose.ValidateContext), so no value is longer than purpose.MaxContextValue.
func Context(domain, installation, scope, purposeName string, generation uint64) []byte {
	var b []byte
	for _, f := range [...]struct{ k, v string }{
		{"domain", domain}, {"installation", installation}, {"scope", scope}, {"purpose", purposeName},
		{"generation", strconv.FormatUint(generation, 10)},
	} {
		b = binary.BigEndian.AppendUint32(b, uint32(len(f.k))) //nolint:gosec // a key of this list
		b = append(b, f.k...)
		b = binary.BigEndian.AppendUint32(b, uint32(len(f.v))) //nolint:gosec // a value of at most purpose.MaxContextValue octets
		b = append(b, f.v...)
	}
	return b
}

// HasRoot says whether the ROOT purpose has a root key set.
func (s *Store) HasRoot(name string) bool {
	_, err := s.root(name)
	return err == nil
}

// RootEncrypt makes the blob of the plaintext under the newest version of the root of the purpose and the canonical context, and returns
// it with the key_id of the root. A purpose with no root key set is ErrAbsent.
func (s *Store) RootEncrypt(name string, context, plaintext []byte) ([]byte, string, error) {
	r, err := s.root(name)
	if err != nil {
		return nil, "", err
	}
	version, key := r.newest()
	header := make([]byte, 0, blobHeaderLen)
	header = append(header, blobFormat)
	header = binary.BigEndian.AppendUint32(header, version)
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, "", fmt.Errorf("keystore: salt: %w", err)
	}
	header = append(header, salt...)
	nonce := make([]byte, nonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return nil, "", fmt.Errorf("keystore: nonce: %w", err)
	}
	header = append(header, nonce...)
	aead, err := subkeyAEAD(key, version, salt, context)
	if err != nil {
		return nil, "", err
	}
	blob := make([]byte, 0, blobHeaderLen+len(plaintext)+tagLen)
	blob = append(blob, header...)
	return aead.Seal(blob, nonce, plaintext, context), r.keyID, nil
}

// RootDecrypt opens a blob under the root of the purpose and the canonical context, and returns the plaintext with the key_id of the
// root. A blob that does not open is ErrBlob; a purpose with no root key set is ErrAbsent.
func (s *Store) RootDecrypt(name string, context, blob []byte) ([]byte, string, error) {
	r, err := s.root(name)
	if err != nil {
		return nil, "", err
	}
	if len(blob) < blobHeaderLen+tagLen || blob[0] != blobFormat {
		return nil, "", ErrBlob
	}
	version := binary.BigEndian.Uint32(blob[1:5])
	if version == 0 || int64(version) > int64(len(r.versions)) {
		return nil, "", ErrBlob
	}
	salt := blob[5 : 5+saltLen]
	nonce := blob[5+saltLen : blobHeaderLen]
	aead, err := subkeyAEAD(r.versions[version-1], version, salt, context)
	if err != nil {
		return nil, "", err
	}
	plaintext, err := aead.Open(nil, nonce, blob[blobHeaderLen:], context)
	if err != nil {
		return nil, "", ErrBlob
	}
	return plaintext, r.keyID, nil
}

func (s *Store) root(name string) (*rootSet, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.roots[name]
	if !ok {
		return nil, ErrAbsent
	}
	return r, nil
}

// subkeyAEAD is AES-256-GCM under the subkey of one blob: HKDF-SHA384 of the version's key, the blob's salt, and the info rootInfo, the
// version and the canonical context. The subkey is cleared once the cipher holds it.
func subkeyAEAD(key []byte, version uint32, salt, context []byte) (cipher.AEAD, error) {
	info := make([]byte, 0, len(rootInfo)+1+4+len(context))
	info = append(info, rootInfo...)
	info = append(info, 0)
	info = binary.BigEndian.AppendUint32(info, version)
	info = append(info, context...)
	sub, err := hkdf.Key(sha512.New384, key, salt, string(info), rootKeyLen)
	if err != nil {
		return nil, fmt.Errorf("keystore: hkdf: %w", err)
	}
	defer clear(sub)
	block, err := aes.NewCipher(sub)
	if err != nil {
		return nil, fmt.Errorf("keystore: aes: %w", err)
	}
	return cipher.NewGCM(block)
}

// rootFile is the subject of a problem of the root key set file of a purpose.
func rootFile(name string) string { return fmt.Sprintf("root key set file of purpose %q", name) }

// checkRootFile reads the root key set file of a purpose for checkAll, and returns the problem with its subject, or "".
func checkRootFile(path, name string, purposes *purpose.Set) (*rootSet, string) {
	decl, ok := purposes.Lookup(name)
	switch {
	case !ok:
		return nil, "a root key set file in the state directory: not the file of a declared purpose"
	case decl.Algorithm != ROOT:
		return nil, rootFile(name) + ": the purpose is not a ROOT purpose"
	}
	r, p := readRoot(path)
	if p != "" {
		return nil, rootFile(name) + ": " + p
	}
	return r, ""
}

// readRoot reads and parses a root key set file, after the checks of a key file. It returns the problem, without the path, or "".
func readRoot(path string) (*rootSet, string) {
	data, p := readChecked(path, int64(maxRootFile)+1)
	if p != "" {
		return nil, p
	}
	defer clear(data)
	return parseRoot(data)
}

// parseRoot reads the key set of the bytes of a root key set file. The keys are copies: the caller clears the bytes.
func parseRoot(data []byte) (*rootSet, string) {
	body, ok := bytes.CutPrefix(data, []byte(rootMagic))
	switch {
	case len(data) > maxRootFile:
		return nil, fmt.Sprintf("more than %d versions", MaxRootVersions)
	case !ok:
		return nil, "not a root key set file"
	case len(body) == 0 || len(body)%rootRecordLen != 0:
		return nil, "not a whole number of versions, or none"
	}
	r := &rootSet{}
	for i := 0; i < len(body); i += rootRecordLen {
		want := uint32(i/rootRecordLen) + 1
		if binary.BigEndian.Uint32(body[i:i+4]) != want {
			return nil, fmt.Sprintf("version %d is not where it should be: the versions are 1, 2, 3 and so on, in order", want)
		}
		r.versions = append(r.versions, bytes.Clone(body[i+4:i+rootRecordLen]))
	}
	mac := hmac.New(sha256.New, r.versions[0])
	mac.Write([]byte(rootKeyIDLabel))
	r.keyID = hex.EncodeToString(mac.Sum(nil))
	return r, ""
}

// encodeRoot is the bytes of a root key set file for the keys of its versions, oldest first.
func encodeRoot(versions [][]byte) []byte {
	out := make([]byte, 0, len(rootMagic)+len(versions)*rootRecordLen)
	out = append(out, rootMagic...)
	for i, k := range versions {
		out = binary.BigEndian.AppendUint32(out, uint32(i)+1)
		out = append(out, k...)
	}
	return out
}

// AddRootVersion adds a new version, a new random AES-256 key, to the root key set of a ROOT purpose in the state directory, and makes
// the set with its version 1 when there is none. It is how a lab makes its root and rotates it: a driver never makes a root on its own
// (record 0048), so the person who runs the lab does, and the driver serves the set it reads at its start (a new version is served from
// the next start; blobs made under the older versions keep opening).
//
// The state directory is made when it is absent, and held to the rules of Open; an existing set is read with the checks of Open. The new
// file holds the old versions as they were and the new one after them; it is written to a temporary file, synced, and renamed over the
// old one, and the directory is synced. Two callers at once are serialised by an exclusive lock on the directory, so no version is lost.
// It returns the new version. The error names the purpose and never a path; the log has the paths.
func AddRootVersion(dir string, purposes *purpose.Set, name string, log *slog.Logger) (uint32, error) {
	decl, ok := purposes.Lookup(name)
	if !ok || decl.Algorithm != ROOT {
		return 0, fmt.Errorf("keystore: %q is not a ROOT purpose of the declaration", name)
	}
	if err := makeDir(dir, log); err != nil {
		return 0, err
	}
	if p := checkDir(dir); p != "" {
		logTo(log).Warn("state refused", "path", dir, "problem", "state directory: "+p)
		return 0, &ProblemsError{Problems: []string{"state directory: " + p}}
	}
	d, err := os.Open(dir) //nolint:gosec // the state directory
	if err != nil {
		logTo(log).Error("state directory cannot be opened", "path", dir, "error", err.Error())
		return 0, fmt.Errorf("keystore: the state directory cannot be opened: %w", withoutPath(err))
	}
	defer func() { _ = d.Close() }()
	if err := syscall.Flock(int(d.Fd()), syscall.LOCK_EX); err != nil {
		return 0, fmt.Errorf("keystore: the state directory cannot be locked: %w", err)
	}
	defer func() { _ = syscall.Flock(int(d.Fd()), syscall.LOCK_UN) }()

	path := filepath.Join(dir, name+rootExt)
	var versions [][]byte
	switch _, err := os.Lstat(path); {
	case err == nil:
		r, p := readRoot(path)
		if p != "" {
			logTo(log).Warn("state refused", "path", path, "problem", rootFile(name)+": "+p)
			return 0, &ProblemsError{Problems: []string{rootFile(name) + ": " + p}}
		}
		versions = r.versions
	case !errors.Is(err, fs.ErrNotExist):
		logTo(log).Error("root key set file cannot be read", "path", path, "error", err.Error())
		return 0, fmt.Errorf("keystore: %s cannot be read: %w", rootFile(name), withoutPath(err))
	}
	defer func() {
		for _, k := range versions {
			clear(k)
		}
	}()
	if len(versions) >= MaxRootVersions {
		return 0, fmt.Errorf("keystore: %s holds %d versions, the most it may", rootFile(name), MaxRootVersions)
	}
	key := make([]byte, rootKeyLen)
	if _, err := rand.Read(key); err != nil {
		return 0, fmt.Errorf("keystore: root key: %w", err)
	}
	versions = append(versions, key)
	data := encodeRoot(versions)
	defer clear(data)
	tmp, err := writeTemp(dir, data)
	if err != nil {
		logTo(log).Error("root key set file cannot be written", "path", dir, "error", err.Error())
		return 0, fmt.Errorf("keystore: %s cannot be written", rootFile(name))
	}
	defer func() { _ = os.Remove(tmp) }()
	if err := os.Rename(tmp, path); err != nil {
		logTo(log).Error("root key set file cannot be placed", "path", path, "error", err.Error())
		return 0, fmt.Errorf("keystore: %s cannot be placed: %w", rootFile(name), withoutPath(err))
	}
	if err := syncDir(dir); err != nil {
		logTo(log).Error("state directory cannot be synced", "path", dir, "error", err.Error())
		return 0, errors.New("keystore: the state directory cannot be synced")
	}
	return uint32(len(versions)), nil //nolint:gosec // at most MaxRootVersions
}
