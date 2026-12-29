//go:build unix

package main

import (
	"errors"
	"strconv"

	"github.com/Vasant18/whimsey/internal/selftest"
)

func (c *cli) selftest(args []string) error {
	fs := set("selftest")
	live := fs.Bool("live", false, "")
	connection := fs.String("connection", "", "")
	tokenFile := fs.String("agent-token-file", "", "")
	write := fs.Bool("write", false, "")
	const form = "selftest [--live --connection NAME --agent-token-file F]"
	if _, err := exactly(fs, args, 0, form); err != nil {
		return err
	}
	switch {
	case *write:
		return wrongUse("--write is not built: send one write through the API and approve it")
	case !*live && (*connection != "" || *tokenFile != ""):
		return wrongUse("usage: whimsey %s", form)
	case *live:
		if *connection == "" || *tokenFile == "" {
			return wrongUse("usage: whimsey %s", form)
		}
		return c.selftestLive(*connection, *tokenFile)
	}
	ctx, stop := until(c.ctx)
	defer stop()
	total := 0
	failed, err := selftest.Run(ctx, func(check string, err error) {
		total++
		if err != nil {
			c.printf("FAILED  %s: %s\n", check, err.Error())
			return
		}
		c.printf("ok      %s\n", check)
	})
	if err != nil {
		return fail(exitFailed, "selftest", err)
	}
	if failed > 0 {
		return fail(exitVerify, "selftest", errors.New("this build did not hold what it promises"))
	}
	c.printf("%s checks held, against a fake provider: no account was used\n", strconv.Itoa(total))
	return nil
}
