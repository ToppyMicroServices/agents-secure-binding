// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package operationjournal

import (
	"encoding/binary"
	"math"
)

// Draft10TaskContext frames the task, scoped operation ID and canonical
// request digest for a proof under an operation-aware profile. The sender
// and receiver each derive the reservation from their own application
// request. Use this same reservation with ReserveAcceptance. Fresh proof
// metadata must stay outside the stable operation ID and request digest.
//
// The transcript starts with a fixed domain and NUL, then three fields
// in the order above, each prefixed with an unsigned 32-bit byte count.
// Constructing it does not reserve or start the operation.
func Draft10TaskContext(task []byte, op Reservation) ([]byte, error) {
	if err := ValidateReservation(op); err != nil {
		return nil, err
	}
	const domain = "ASB-OPERATION-DRAFT10\x00"
	if len(task) == 0 || uint64(len(task))+uint64(len(domain)+12+len(op.OperationID)+len(op.RequestDigest)) > math.MaxUint32 {
		return nil, ErrInvalidRecord
	}
	out := []byte(domain)
	for _, v := range [][]byte{task, []byte(op.OperationID), []byte(op.RequestDigest)} {
		out = binary.BigEndian.AppendUint32(out, uint32(len(v)))
		out = append(out, v...)
	}
	return out, nil
}
