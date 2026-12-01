/**
 *  Copyright 2014 Paul Querna
 *
 *  Licensed under the Apache License, Version 2.0 (the "License");
 *  you may not use this file except in compliance with the License.
 *  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 *
 */

package otp

import (
	"sync"
	"sync/atomic"
)

// ValidationState records the highest counter value that has been
// successfully validated for a secret. It is the basis of replay
// protection: once a passcode generated from a given counter has been
// accepted, the same passcode (and any passcode for an equal or lower
// counter) must be rejected.
//
// A ValidationState is safe for concurrent use.
type ValidationState struct {
	// claimed distinguishes the initial state (no successful validation
	// yet) from a state whose highest claimed counter is 0, which is a
	// valid HOTP/TOTP counter value.
	claimed     uint32
	lastCounter uint64
}

// LastCounter returns the highest counter that has been successfully
// validated so far. A return value of 0 means no successful validation
// has occurred yet.
func (s *ValidationState) LastCounter() uint64 {
	return atomic.LoadUint64(&s.lastCounter)
}

// CheckAndClaim atomically claims the given counter for a successful
// validation. It returns true when the counter is strictly higher than
// every previously claimed counter, in which case the counter is
// recorded. It returns false when a counter greater than or equal to
// this one has already been claimed, meaning the passcode is a replay.
func (s *ValidationState) CheckAndClaim(counter uint64) bool {
	for {
		if atomic.LoadUint32(&s.claimed) == 0 {
			if !atomic.CompareAndSwapUint32(&s.claimed, 0, 1) {
				continue
			}
			atomic.StoreUint64(&s.lastCounter, counter)
			return true
		}

		last := atomic.LoadUint64(&s.lastCounter)
		if counter <= last {
			return false
		}
		if atomic.CompareAndSwapUint64(&s.lastCounter, last, counter) {
			return true
		}
	}
}

var (
	validationStatesMu sync.RWMutex
	validationStates   = map[string]*ValidationState{}
)

// ValidationStateForSecret returns the process-wide replay-protection
// state associated with a secret, creating it on first use. All
// validation calls using the same secret share the same state, so a
// passcode accepted by one request cannot be accepted again by a
// concurrent request using the same passcode.
func ValidationStateForSecret(secret string) *ValidationState {
	validationStatesMu.RLock()
	state, ok := validationStates[secret]
	validationStatesMu.RUnlock()
	if ok {
		return state
	}

	validationStatesMu.Lock()
	defer validationStatesMu.Unlock()
	if state, ok = validationStates[secret]; ok {
		return state
	}
	state = &ValidationState{}
	validationStates[secret] = state
	return state
}

// ResetValidationStates clears all recorded validation state. It is
// intended for tests that need a deterministic replay-protection state.
func ResetValidationStates() {
	validationStatesMu.Lock()
	defer validationStatesMu.Unlock()
	validationStates = map[string]*ValidationState{}
}
