// Package vaultstore adapts a separately provisioned encrypted Vault to the
// Wallet history port. Provisioning, key custody and lifecycle belong to the
// trusted Wallet composition, not the Node or candidate.
package vaultstore

import (
	"bytes"
	"errors"

	"github.com/lainio/err2"
	"github.com/lainio/err2/try"
	"github.com/lainio/ic/internal/core/wire"
	"github.com/lainio/ic/storage"
	"github.com/lainio/ic/wallet"
)

var errHistoryUnchanged = errors.New("wallet history unchanged")

const (
	historyNamespace = "wallet-established-pw-history-v2"
	historyKey       = "history"
	maxRecordBytes   = wallet.MaxAcceptedRecordBytes +
		wallet.MaxCompanionBytes + 32
)

type historyRecord struct {
	_         struct{} `cbor:",toarray"`
	Version   uint8
	Role      wallet.Role
	Accepted  []byte
	Companion []byte
}

// Store owns no lifecycle or keys; the supplied Vault must be provisioned in a
// separate database under independent keys/accounting. It must remain open
// until operations finish. This adapter does not authenticate wallet ownership.
type Store struct {
	vault *storage.Vault
}

var _ wallet.HistoryStore = (*Store)(nil)

// New borrows an independently provisioned open Wallet Vault.
func New(vault *storage.Vault) (*Store, error) {
	if vault == nil {
		return nil, wallet.ErrConfiguration
	}
	return &Store{vault: vault}, nil
}

// RetainEstablishedPWHistoryV2 is a persistence port, called after the Wallet
// authenticates the candidate. Comparison and publication share one Update.
func (s *Store) RetainEstablishedPWHistoryV2(h wallet.EstablishedPWHistoryV2,
) (err error) {
	defer err2.Handle(&err, nil)
	raw := try.To1(wire.Marshal(historyRecord{Version: 1, Role: h.Role,
		Accepted: h.AcceptedRecord, Companion: h.Companion}))
	try.To1(decodeRecord(raw))
	try.Out(s.vault.Update(func(tx storage.WriteTx) (err error) {
		defer err2.Handle(&err, nil)
		if try.To1(tx.HasChild([]byte(historyNamespace))) {
			ns := try.To1(tx.Child([]byte(historyNamespace)))
			existing, found := try.To2(ns.Get([]byte(historyKey)))
			if found {
				try.To1(decodeRecord(existing))
				if !bytes.Equal(existing, raw) {
					return wallet.ErrHistoryConflict
				}
				return errHistoryUnchanged
			}
		}
		ns := try.To1(tx.EnsureChild([]byte(historyNamespace)))
		return ns.Put([]byte(historyKey), raw)
	})).HandleIf(errHistoryUnchanged, err2.Reset).Handle()
	return nil
}

func (s *Store) ReadEstablishedPWHistoryV2() (
	_ wallet.EstablishedPWHistoryV2, _ bool, err error,
) {
	defer err2.Handle(&err, nil)
	var result wallet.EstablishedPWHistoryV2
	var found bool
	try.To(s.vault.View(func(tx storage.ReadTx) (err error) {
		defer err2.Handle(&err, nil)
		if !try.To1(tx.HasChild([]byte(historyNamespace))) {
			return nil
		}
		ns := try.To1(tx.Child([]byte(historyNamespace)))
		raw, exists := try.To2(ns.Get([]byte(historyKey)))
		if exists {
			result = try.To1(decodeRecord(raw))
			found = true
		}
		return nil
	}))
	return result, found, nil
}

func decodeRecord(raw []byte) (wallet.EstablishedPWHistoryV2, error) {
	var r historyRecord
	if len(raw) == 0 || len(raw) > maxRecordBytes ||
		wire.DecMode.Unmarshal(raw, &r) != nil {
		return wallet.EstablishedPWHistoryV2{}, wallet.ErrCorruptHistory
	}
	canonical, err := wire.Marshal(r)
	if err != nil || !bytes.Equal(canonical, raw) || r.Version != 1 ||
		(r.Role != wallet.Requester && r.Role != wallet.Target) ||
		len(r.Accepted) == 0 ||
		len(r.Accepted) > wallet.MaxAcceptedRecordBytes ||
		len(r.Companion) == 0 || len(r.Companion) > wallet.MaxCompanionBytes {
		return wallet.EstablishedPWHistoryV2{}, wallet.ErrCorruptHistory
	}
	return wallet.EstablishedPWHistoryV2{Role: r.Role,
		AcceptedRecord: r.Accepted, Companion: r.Companion}, nil
}
