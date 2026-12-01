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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidationStateCheckAndClaim(t *testing.T) {
	state := &ValidationState{}

	require.Equal(t, uint64(0), state.LastCounter(), "no counter should be recorded initially")

	require.True(t, state.CheckAndClaim(0), "claiming counter 0 from the initial state must succeed")
	require.False(t, state.CheckAndClaim(0), "claiming counter 0 again must be a replay")
	require.False(t, state.CheckAndClaim(0), "replays stay rejected")

	require.True(t, state.CheckAndClaim(2), "a higher counter must be claimable")
	require.Equal(t, uint64(2), state.LastCounter())
	require.False(t, state.CheckAndClaim(1), "a lower counter must be rejected after advancing")
	require.False(t, state.CheckAndClaim(2), "the same higher counter must also be rejected")

	require.True(t, state.CheckAndClaim(3), "the next counter must be claimable")
	require.Equal(t, uint64(3), state.LastCounter())
}

func TestValidationStateForSecretIsShared(t *testing.T) {
	ResetValidationStates()

	first := ValidationStateForSecret("shared-secret")
	second := ValidationStateForSecret("shared-secret")
	require.True(t, first == second, "the same secret must map to the same state")

	require.True(t, first.CheckAndClaim(5))
	require.False(t, second.CheckAndClaim(5), "state must be shared across lookups")

	other := ValidationStateForSecret("another-secret")
	require.True(t, other.CheckAndClaim(5), "different secrets must have independent state")

	ResetValidationStates()
	fresh := ValidationStateForSecret("shared-secret")
	require.True(t, first != fresh, "a reset must hand out fresh state")
	require.True(t, fresh.CheckAndClaim(0), "fresh state must accept counter 0")
}

func TestValidationStateConcurrentClaim(t *testing.T) {
	state := &ValidationState{}

	const goroutines = 64
	var wg sync.WaitGroup
	var winners int64

	wg.Add(goroutines)
	for i := 0; i < goroutines; i++ {
		go func() {
			defer wg.Done()
			if state.CheckAndClaim(9) {
				atomic.AddInt64(&winners, 1)
			}
		}()
	}
	wg.Wait()

	assert.Equal(t, int64(1), winners, "exactly one goroutine may claim a counter")
	assert.Equal(t, uint64(9), state.LastCounter())
}
