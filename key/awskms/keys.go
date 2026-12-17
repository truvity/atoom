package awskms

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"

	"github.com/truvity/atoom/key/keyid"
	"github.com/truvity/atoom/key/purpose"
)

// The algorithms of the key-store port (keystore.proto).
const (
	ES384    = purpose.ES384    // ECDSA over P-384 with SHA-384 (RFC 7518, section 3.4); KMS ECC_NIST_P384 and ECDSA_SHA_384
	ES256    = purpose.ES256    // ECDSA over P-256 with SHA-256; KMS ECC_NIST_P256 and ECDSA_SHA_256
	RS256    = purpose.RS256    // RSASSA-PKCS1-v1_5 over SHA-256 with RSA-2048; KMS RSA_2048 and RSASSA_PKCS1_V1_5_SHA_256
	ECDHP384 = purpose.ECDHP384 // ECDH over P-384; KMS ECC_NIST_P384 with the key usage KEY_AGREEMENT
	ROOT     = purpose.ROOT     // a root key; KMS SYMMETRIC_DEFAULT with the key usage ENCRYPT_DECRYPT, which has no public key
)

// algorithmFor returns the algorithm the host declared for a purpose, and false when it declared none.
func (s *Service) algorithmFor(name string) (string, bool) {
	d, ok := s.purposes.Lookup(name)
	return d.Algorithm, ok
}

// kmsShape is how an algorithm is a KMS key: its key spec, its key usage, and what Sign needs.
type kmsShape struct {
	spec      types.KeySpec
	usage     types.KeyUsageType
	signing   types.SigningAlgorithmSpec
	digestLen int
}

var shapes = map[string]kmsShape{
	ES384:    {types.KeySpecEccNistP384, types.KeyUsageTypeSignVerify, types.SigningAlgorithmSpecEcdsaSha384, 48},
	ES256:    {types.KeySpecEccNistP256, types.KeyUsageTypeSignVerify, types.SigningAlgorithmSpecEcdsaSha256, 32},
	RS256:    {types.KeySpecRsa2048, types.KeyUsageTypeSignVerify, types.SigningAlgorithmSpecRsassaPkcs1V15Sha256, 32},
	ECDHP384: {types.KeySpecEccNistP384, types.KeyUsageTypeKeyAgreement, "", 0},
	ROOT:     {types.KeySpecSymmetricDefault, types.KeyUsageTypeEncryptDecrypt, "", 0},
}

// Sentinel errors of the key operations; the service maps them to refusals.
var (
	errAbsent    = errors.New("awskms: no key for the purpose")
	errAlgorithm = errors.New("awskms: the key has another algorithm")
	errPeer      = errors.New("awskms: the peer public key is not a P-384 point")
	errState     = errors.New("awskms: the key is not usable")
)

// stateError is a KMS key that exists and cannot be used: disabled, pending deletion or import. The state is the journal's, not the
// caller's.
type stateError struct{ state types.KeyState }

func (e *stateError) Error() string { return "awskms: the key is " + string(e.state) }
func (e *stateError) Unwrap() error { return errState }

// cached returns the key of a purpose that was read before, or nil when it was not. A key of another algorithm than the one asked for
// (when one is asked for) is errAlgorithm. The lock is held for the lookup only.
func (s *Service) cached(name, algorithm string) (*key, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, ok := s.keys[name]
	switch {
	case !ok:
		return nil, nil
	case algorithm != "" && k.algorithm != algorithm:
		return nil, errAlgorithm
	}
	return k, nil
}

// keep stores the key that a call read, unless another call stored one first: that one stays, so that every caller serves the same key.
func (s *Service) keep(name string, k *key) *key {
	s.mu.Lock()
	defer s.mu.Unlock()
	if first, ok := s.keys[name]; ok {
		return first
	}
	s.keys[name] = k
	return k
}

// load returns the key of a purpose: from memory when it was read before, else from KMS by its identifier or alias, else (when make is
// true and the host allows it) made. made reports that this call made the key.
//
// The lock is never held across a call to KMS (the lookup, the read of the public key, the making of a key): the memory is checked under
// the lock, the lock is let go, KMS is asked, and the lock is taken again to store the key. Two calls that read the same purpose at once
// both ask KMS, and the one that stores first wins: both return that key. If both make the key, the alias is the lock (makeKey): one
// names its key and the other schedules its own for deletion and reads the winner's.
func (s *Service) load(ctx context.Context, name, algorithm string, create bool) (k *key, made bool, err error) {
	if k, err := s.cached(name, algorithm); k != nil || err != nil {
		return k, false, err
	}
	want, _ := s.algorithmFor(name)
	if algorithm != "" && algorithm != want {
		return nil, false, errAlgorithm
	}
	meta, err := s.describe(ctx, s.reference(name))
	fresh := false // this call went through makeKey: KMS may not show a new key everywhere yet
	switch {
	case errors.Is(err, errAbsent) && create && s.create && s.ids[name] == "" && want != ROOT:
		// A purpose that the host names a key for is the deployment's to make: an alias that the driver made would not be the one named.
		// So is a root, whatever the host allowed: it is a custody key, made by the deployment and never by a driver.
		meta, made, err = s.makeKey(ctx, name, want)
		if err != nil {
			return nil, false, err
		}
		fresh = true
	case err != nil:
		return nil, false, err
	}
	if err := checkShape(meta, want); err != nil {
		return nil, false, err
	}
	k = &key{id: aws(meta.Arn), algorithm: want}
	if want == ROOT {
		// A symmetric key has no public key (GetPublicKey refuses it), so its key_id is its ARN.
		k.keyID = k.id
	} else {
		var pub *kms.GetPublicKeyOutput
		read := func() (err error) {
			pub, err = s.api.GetPublicKey(ctx, &kms.GetPublicKeyInput{KeyId: meta.Arn})
			return err
		}
		if fresh {
			err = retryNotFound(ctx, read)
		} else {
			err = read()
		}
		if err != nil {
			return nil, false, err
		}
		k.spki = bytes.Clone(pub.PublicKey)
		k.keyID = keyid.KMS(k.id, k.spki)
	}
	if meta.CreationDate != nil {
		k.createdAt = *meta.CreationDate
	}
	return s.keep(name, k), made, nil
}

// describe reads a KMS key by identifier, ARN or alias. A key that is not there is errAbsent; one that is there and not enabled is a
// *stateError.
func (s *Service) describe(ctx context.Context, ref string) (*types.KeyMetadata, error) {
	meta, err := s.metadata(ctx, ref)
	if err != nil {
		if notFound(err) {
			return nil, errAbsent
		}
		return nil, err
	}
	return enabled(meta)
}

// metadata reads the metadata of a KMS key by identifier, ARN or alias, whatever the key's state. An error is the one KMS answered.
func (s *Service) metadata(ctx context.Context, ref string) (*types.KeyMetadata, error) {
	out, err := s.api.DescribeKey(ctx, &kms.DescribeKeyInput{KeyId: &ref})
	if err != nil {
		return nil, err
	}
	meta := out.KeyMetadata
	if meta == nil || meta.Arn == nil {
		return nil, errors.New("awskms: DescribeKey answered without key metadata")
	}
	return meta, nil
}

// enabled returns the metadata of a key that can be used, and a *stateError for one that cannot.
func enabled(meta *types.KeyMetadata) (*types.KeyMetadata, error) {
	if meta.KeyState != types.KeyStateEnabled {
		return nil, &stateError{state: meta.KeyState}
	}
	return meta, nil
}

func notFound(err error) bool {
	var nf *types.NotFoundException
	return errors.As(err, &nf)
}

// checkShape holds a found key to the algorithm of its purpose: a purpose has one algorithm for its whole life and a key is never
// replaced, so a key of another spec or usage is refused, not used and not recreated. A key that KMS did not make (imported material,
// or a key store of the customer's) is refused too: the key must have been born in KMS.
func checkShape(meta *types.KeyMetadata, algorithm string) error {
	sh := shapes[algorithm]
	if meta.KeySpec != sh.spec || meta.KeyUsage != sh.usage {
		return errAlgorithm
	}
	if meta.Origin != "" && meta.Origin != types.OriginTypeAwsKms && meta.Origin != types.OriginTypeAwsCloudhsm {
		return errAlgorithm
	}
	return nil
}

// makeKey makes the KMS key of a purpose under its alias. The alias is the lock: CreateAlias refuses a name that is taken, so of two
// callers that make a key at once one keeps its key and the other schedules its own for deletion and reads the winner's.
//
// An error from CreateAlias does not say that the alias was not made. KMS may have made it and its answer been lost: a 5xx or a reset
// connection that the SDK's retryer sends again, to be answered AlreadyExistsException, or a caller's context that ended first. So after
// any error the alias is read back, and the new key is scheduled for deletion only when the alias is seen to name another key, or no key.
// A key that the alias names is never scheduled for deletion: when the alias cannot be read the new key is kept, because a key with no
// alias costs its monthly price, while a key scheduled for deletion under its alias is a purpose whose key is replaced.
func (s *Service) makeKey(ctx context.Context, name, algorithm string) (meta *types.KeyMetadata, made bool, err error) {
	sh := shapes[algorithm]
	desc := fmt.Sprintf("atoom key for the purpose %s (%s)", name, algorithm)
	created, err := s.api.CreateKey(ctx, &kms.CreateKeyInput{
		KeySpec:     sh.spec,
		KeyUsage:    sh.usage,
		Description: &desc,
		Tags: []types.Tag{
			{TagKey: ptr(TagPurpose), TagValue: &name},
			{TagKey: ptr(TagAlgorithm), TagValue: &algorithm},
			{TagKey: ptr(TagManagedBy), TagValue: ptr(managedBy)},
		},
	})
	if err != nil {
		return nil, false, err
	}
	if created.KeyMetadata == nil || created.KeyMetadata.KeyId == nil {
		return nil, false, errors.New("awskms: CreateKey answered without key metadata")
	}
	id := *created.KeyMetadata.KeyId
	alias := s.Alias(name)
	err = retryNotFound(ctx, func() error {
		_, err := s.api.CreateAlias(ctx, &kms.CreateAliasInput{AliasName: &alias, TargetKeyId: &id})
		return err
	})
	if err == nil {
		s.log().Info("key made", "purpose", name, "algorithm", algorithm, "alias", alias)
		return created.KeyMetadata, true, nil
	}
	var exists *types.AlreadyExistsException
	taken := errors.As(err, &exists)
	target, rerr := s.aliasTarget(ctx, alias)
	switch {
	case rerr == nil && aws(target.KeyId) == id:
		// KMS made the alias and its answer was lost: the key is this call's.
		s.log().Info("key made", "purpose", name, "algorithm", algorithm, "alias", alias)
		return created.KeyMetadata, true, nil
	case rerr == nil:
		// Another caller named its key first. The key that was just made has no alias, so nothing can reach it: it goes.
		s.log().Info("another caller made the key first; keeping its key", "purpose", name, "alias", alias)
		s.discard(ctx, id)
		meta, err = enabled(target)
		return meta, false, err
	case errors.Is(rerr, errAbsent) && !taken:
		// The alias was not made, so nothing can reach the key that was just made: it goes.
		s.discard(ctx, id)
		return nil, false, err
	default:
		// The alias could not be read, or KMS said it was taken and then that it is not there: whose key it names is not known, and a key
		// that may be named is kept.
		s.log().Warn("the alias of a new key could not be read back; the key is kept", "purpose", name, "alias", alias, "key", id, "error", rerr.Error())
		return nil, false, err
	}
}

// aliasTarget reads the key that an alias names, whatever its state, with a context of its own: the caller's may have ended, and whether
// a new key is scheduled for deletion depends on the answer. An alias that is not there is errAbsent once KMS has said so a few times
// (retryNotFound), since a new alias may not be visible everywhere at once.
func (s *Service) aliasTarget(ctx context.Context, alias string) (*types.KeyMetadata, error) {
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	var meta *types.KeyMetadata
	err := retryNotFound(rctx, func() (err error) {
		meta, err = s.metadata(rctx, alias)
		return err
	})
	switch {
	case notFound(err):
		return nil, errAbsent
	case err != nil:
		return nil, err
	case meta.KeyId == nil:
		return nil, errors.New("awskms: DescribeKey answered without a key identifier")
	}
	return meta, nil
}

// discard schedules a KMS key that the driver made and cannot name for deletion, after the shortest waiting time. A failure is logged and
// does not fail the call: the key costs its monthly price until someone deletes it, and has no alias.
func (s *Service) discard(ctx context.Context, id string) {
	// The caller's deadline may be spent; the deletion is housekeeping.
	dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	days := int32(pendingWindowDays)
	if _, err := s.api.ScheduleKeyDeletion(dctx, &kms.ScheduleKeyDeletionInput{KeyId: &id, PendingWindowInDays: &days}); err != nil {
		s.log().Warn("a key without an alias could not be scheduled for deletion", "key", id, "error", err.Error())
	}
}

// retryNotFound runs f again, a few times and after a short wait, while it answers NotFoundException. The KMS API is eventually
// consistent: a key that CreateKey has just returned may not be visible to the next call for a moment, and the calls that follow a
// creation (CreateAlias, GetPublicKey) are the ones that see it.
func retryNotFound(ctx context.Context, f func() error) error {
	for attempt := 0; ; attempt++ {
		err := f()
		var nf *types.NotFoundException
		if err == nil || !errors.As(err, &nf) || attempt >= 4 {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(attempt+1) * 50 * time.Millisecond):
		}
	}
}

func ptr[T any](v T) *T { return &v }

func aws(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
