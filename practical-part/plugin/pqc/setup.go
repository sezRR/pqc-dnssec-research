package pqc

import (
	"strconv"

	"coredns-pqc/internal/keys"
	"github.com/coredns/caddy"
	"github.com/coredns/coredns/core/dnsserver"
	"github.com/coredns/coredns/plugin"
)

func init() {
	plugin.Register("pqc", setup)
	plugin.Register("ecdsa", setupECDSA)
}

func setup(c *caddy.Controller) error {
	return setupAlgorithm(c, "pqc")
}

func setupECDSA(c *caddy.Controller) error {
	return setupAlgorithm(c, "ecdsa")
}

func setupAlgorithm(c *caddy.Controller, name string) error {
	var handler *Handler
	for c.Next() {
		if handler != nil {
			return plugin.Error(name, plugin.ErrOnce)
		}
		args := c.RemainingArgs()
		if len(args) != 2 {
			return plugin.Error(name, c.ArgErr())
		}
		maxUDP := uint64(1232)
		for c.NextBlock() {
			if c.Val() != "max_udp" {
				return plugin.Error(name, c.Errf("unknown option %q", c.Val()))
			}
			values := c.RemainingArgs()
			if len(values) != 1 {
				return plugin.Error(name, c.ArgErr())
			}
			value, err := strconv.ParseUint(values[0], 10, 16)
			if err != nil || value < 512 || value > 1232 {
				return plugin.Error(name, c.Err("max_udp must be in 512..1232"))
			}
			maxUDP = value
		}
		var err error
		if name == "ecdsa" {
			private, loadErr := keys.LoadECDSA(args[1])
			if loadErr != nil {
				return plugin.Error(name, loadErr)
			}
			handler, err = NewECDSA(args[0], private, uint16(maxUDP))
		} else {
			private, loadErr := keys.LoadPrivate(args[1])
			if loadErr != nil {
				return plugin.Error(name, loadErr)
			}
			handler, err = New(args[0], private, uint16(maxUDP))
		}
		if err != nil {
			return plugin.Error(name, err)
		}
	}
	if handler == nil {
		return plugin.Error(name, c.ArgErr())
	}
	dnsserver.GetConfig(c).AddPlugin(func(_ plugin.Handler) plugin.Handler { return handler })
	return nil
}
