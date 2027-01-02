// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package gatewayroute

import "time"

// ReserveBoth must return nil only after confirming both single-use insertions
// with the requested retention and consistency. A transactional store may
// implement it atomically. A confirmed abort of that transaction must leave
// no new key. An error alone says nothing about which writes committed.
type ReserveBoth func(holderKey, routeKey string, retainUntil time.Time) error

// SequentialReservations adapts a store's atomic MarkUsed operation. There
// is deliberately no delete, even if the second insertion fails or times out.
func SequentialReservations(markUsed func(string, time.Time) error) ReserveBoth {
	if markUsed == nil {
		return nil
	}
	return func(holderKey, routeKey string, retainUntil time.Time) error {
		if err := markUsed(holderKey, retainUntil); err != nil {
			return err
		}
		return markUsed(routeKey, retainUntil)
	}
}
