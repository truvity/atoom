package yubikey

import (
	"context"
	"errors"
	"net/http"

	"connectrpc.com/connect"

	keyv1alpha1 "github.com/truvity/atoom/key/gen/atoom/key/v1alpha1"
	"github.com/truvity/atoom/key/gen/atoom/key/v1alpha1/keyv1alpha1connect"
	"github.com/truvity/atoom/key/yubikey/internal/piv"
)

// The reasons of the unlock service.
const (
	reasonPIN     = "pin"
	reasonBlocked = "pin_blocked"
	reasonMemory  = "memory"
	// reasonRetries: the card has one attempt left. A wrong PIN would block it and need the PUK; the driver does not send a PIN then.
	reasonRetries = "pin_retries"
)

// pinMin and pinMax are the lengths of a PIV PIN (6 to 8 octets).
const pinMin, pinMax = 6, 8

// UnlockHandler returns the Connect handler of the unlock service: a host mounts it only where an administrator, or the person at the
// card, reaches it, and never beside the key-store service for its callers.
func (s *Service) UnlockHandler(opts ...connect.HandlerOption) (string, http.Handler) {
	return keyv1alpha1connect.NewUnlockServiceHandler(unlock{s: s}, opts...)
}

// unlock implements the unlock service over a Service.
type unlock struct {
	keyv1alpha1connect.UnimplementedUnlockServiceHandler
	s *Service
}

// Status says whether the driver holds the PIN and how many tries the card allows (an empty VERIFY, which sends no PIN and spends
// nothing; -1 when the card cannot say or the PIN is verified, which hides the counter).
func (u unlock) Status(ctx context.Context, _ *connect.Request[keyv1alpha1.StatusRequest]) (*connect.Response[keyv1alpha1.StatusResponse], error) {
	s := u.s
	release, cerr := s.enter(ctx, "Status")
	if cerr != nil {
		return nil, cerr
	}
	defer release()
	if s.hold == keyv1alpha1.PinHold_PIN_HOLD_SESSION && s.d.now().Sub(s.used) > s.idle {
		s.lockLocked("the PIN held for the session reached its idle time")
	}
	retries := int32(-1)
	if sess, cerr := s.session(ctx, "Status"); cerr == nil {
		n, verified, err := sess.card.PINStatus(s.budget)
		switch {
		case err != nil && lost(err):
			s.drop("Status", err)
		case err != nil:
			s.log().Warn("the PIN counter could not be read", "error", err.Error())
		case err == nil && !verified:
			retries = int32(min(n, 15)) //nolint:gosec // a PIN counter is 15 at most
		}
	}
	return connect.NewResponse(&keyv1alpha1.StatusResponse{Locked: !s.pin.held(), PinRetries: retries}), nil
}

// Unlock gives the PIN to the card once, and holds it as the call says (record 0026): by default it serves one operation of a key with
// the PIN policy always and is wiped after it; PIN_HOLD_SESSION holds it for the session of the card, which is refused while a declared
// key has the PIN policy always and the touch policy never. A key with the PIN policy once is served by the PIN for the session, as
// before. The PIN is put in locked memory first (a PIN the driver cannot keep is not sent), then tried once: a PIN the card refuses is
// wiped and never tried again, and a card with one try left, or none, is not sent a PIN.
func (u unlock) Unlock(ctx context.Context, req *connect.Request[keyv1alpha1.UnlockRequest]) (*connect.Response[keyv1alpha1.UnlockResponse], error) {
	s := u.s
	pin := req.Msg.GetPin()
	defer clear(pin)
	if len(pin) < pinMin || len(pin) > pinMax {
		return nil, s.refuse(ctx, "Unlock", connect.CodeInvalidArgument, reasonPIN, "pin")
	}
	hold := req.Msg.GetHold()
	switch hold {
	case keyv1alpha1.PinHold_PIN_HOLD_UNSPECIFIED, keyv1alpha1.PinHold_PIN_HOLD_OPERATION:
		hold = keyv1alpha1.PinHold_PIN_HOLD_OPERATION
	case keyv1alpha1.PinHold_PIN_HOLD_SESSION:
		for _, e := range s.plan {
			if e.pin == piv.PINAlways && !e.needsTouch() {
				// The session form leaves no gesture of a person before each use of such a key.
				return nil, s.refuse(ctx, "Unlock", connect.CodeFailedPrecondition, reasonPINSession, "hold")
			}
		}
	default:
		return nil, s.refuse(ctx, "Unlock", connect.CodeInvalidArgument, reasonPIN, "hold")
	}
	release, cerr := s.enter(ctx, "Unlock")
	if cerr != nil {
		return nil, cerr
	}
	defer release()
	sess, cerr := s.session(ctx, "Unlock")
	if cerr != nil {
		return nil, cerr
	}
	retries, verified, err := sess.card.PINStatus(s.budget)
	if err == nil && verified && !sess.verified {
		// Verified, and not by this driver: end it, then read the counter.
		if err = sess.card.EndVerification(s.budget); err == nil {
			retries, verified, err = sess.card.PINStatus(s.budget)
		}
	}
	switch {
	case err != nil:
		return nil, s.cardFailed(ctx, "Unlock", err)
	case verified:
		// This driver verified it in this session: the card is not asked again; the PIN is held anew as the call says.
	case retries == 0:
		return nil, s.refuse(ctx, "Unlock", connect.CodeFailedPrecondition, reasonBlocked, "pin")
	case retries == 1:
		return nil, s.refuse(ctx, "Unlock", connect.CodeFailedPrecondition, reasonRetries, "pin")
	}
	s.stopIdle()
	if err := s.pin.set(pin); err != nil {
		s.log().Error("unlock refused: the PIN cannot be held in locked memory", "error", err.Error())
		return nil, s.refuse(ctx, "Unlock", connect.CodeFailedPrecondition, reasonMemory, "")
	}
	if !verified {
		if err := sess.card.Verify(pin, s.budget); err != nil {
			s.pin.wipe()
			var pe *piv.PINError
			if errors.As(err, &pe) {
				if pe.Retries == 0 {
					return nil, s.refuse(ctx, "Unlock", connect.CodeFailedPrecondition, reasonBlocked, "pin")
				}
				s.log().Warn("unlock refused: the card did not accept the PIN", "retries", pe.Retries)
				return nil, s.refuse(ctx, "Unlock", connect.CodePermissionDenied, reasonPIN, "pin")
			}
			return nil, s.cardFailed(ctx, "Unlock", err)
		}
		sess.verified = true
	}
	s.hold, s.used = hold, s.d.now()
	if hold == keyv1alpha1.PinHold_PIN_HOLD_SESSION {
		s.armIdle()
	}
	s.log().Info("unlocked: the driver holds the PIN in locked memory", "hold", hold.String())
	return connect.NewResponse(&keyv1alpha1.UnlockResponse{}), nil
}

// Lock wipes the PIN the driver holds and ends the card's verification of it (VERIFY with P1 FF, which spends no try).
func (u unlock) Lock(ctx context.Context, _ *connect.Request[keyv1alpha1.LockRequest]) (*connect.Response[keyv1alpha1.LockResponse], error) {
	s := u.s
	release, cerr := s.enter(ctx, "Lock")
	if cerr != nil {
		return nil, cerr
	}
	defer release()
	s.lockLocked("Lock")
	if s.sess != nil {
		if err := s.sess.card.EndVerification(s.budget); err != nil {
			if lost(err) {
				s.drop("Lock", err)
			} else {
				return nil, s.cardFailed(ctx, "Lock", err)
			}
		} else {
			s.sess.verified = false
		}
	}
	s.log().Info("locked: the driver holds no PIN")
	return connect.NewResponse(&keyv1alpha1.LockResponse{}), nil
}
