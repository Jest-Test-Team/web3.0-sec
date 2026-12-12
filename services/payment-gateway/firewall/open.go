package firewall

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/setup"
	"github.com/Jest-Test-Team/web3.0-sec/go/intent"
	"github.com/Jest-Test-Team/web3.0-sec/go/signing"
	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/declog"
	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/signer"
	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/stepup"
	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/store"
)

// Open builds a firewall and all its collaborators from configuration. The returned function
// releases them.
func Open(ctx context.Context, cfg *Config) (*Firewall, func(), error) {
	var closers []func()
	closeAll := func() {
		for i := len(closers) - 1; i >= 0; i-- {
			closers[i]()
		}
	}
	fail := func(err error) (*Firewall, func(), error) { closeAll(); return nil, nil, err }
	d := Deps{Signers: map[string]signer.Signer{}}
	for name, sc := range cfg.Signers {
		s, err := signer.Open(sc)
		if err != nil {
			return fail(fmt.Errorf("signer %s: %w", name, err))
		}
		d.Signers[name] = s
	}
	switch cfg.Store.Kind {
	case "", "memory":
		d.Store = store.NewMemory()
	case "postgres":
		dsn := os.Getenv(cfg.Store.DSNEnv)
		if cfg.Store.DSNEnv == "" || dsn == "" {
			return fail(errors.New("store: postgres needs dsn_env naming a set environment variable"))
		}
		p, err := store.OpenPostgres(ctx, dsn, cfg.Store.Schema)
		if err != nil {
			return fail(err)
		}
		d.Store = p
	default:
		return fail(fmt.Errorf("store: unknown kind %q", cfg.Store.Kind))
	}
	closers = append(closers, d.Store.Close)
	iv, err := intent.New(ctx)
	if err != nil {
		return fail(err)
	}
	closers = append(closers, func() { iv.Close(context.Background()) })
	d.Intent = iv
	if !cfg.KYT.Disabled {
		c, err := setup.Build(ctx, setup.FromEnv())
		if err != nil {
			return fail(fmt.Errorf("kyt: %w", err))
		}
		d.KYT = IntelKYT{C: c}
	}
	if cfg.StepUp != nil {
		if d.StepUp, err = stepup.New(*cfg.StepUp); err != nil {
			return fail(err)
		}
	}
	if cfg.Log.Path != "" {
		sg, err := signing.New(ctx)
		if err != nil {
			return fail(err)
		}
		closers = append(closers, func() { sg.Close(context.Background()) })
		var key signing.KeyFile
		if cfg.Log.KeyFile != "" {
			if key, err = signing.LoadKey(cfg.Log.KeyFile); err != nil {
				return fail(fmt.Errorf("log key: %w", err))
			}
			if key.Secret == "" {
				return fail(errors.New("log key must be a secret key file"))
			}
		}
		lg, err := declog.Open(ctx, sg, key, cfg.Log.Path)
		if err != nil {
			return fail(err)
		}
		closers = append(closers, func() { lg.Close() })
		d.Log = lg
	}
	f, err := New(cfg, d)
	if err != nil {
		return fail(err)
	}
	return f, closeAll, nil
}
