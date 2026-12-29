//go:build unix

package main

import (
	"errors"
	"strconv"
	"strings"

	"github.com/Vasant18/whimsey/internal/clock"
	"github.com/Vasant18/whimsey/internal/config"
	"github.com/Vasant18/whimsey/internal/token"
)

// selftestLive has the running server call the read tools of one connection.
// What a provider holds is not printed: only the shape of each answer.
func (c *cli) selftestLive(connection, tokenFile string) error {
	_, client, err := c.client()
	if err != nil {
		return err
	}
	agent, err := config.ReadFile(tokenFile, token.MaxBytes+2)
	if err != nil {
		return fail(exitUsage, "selftest", err)
	}
	got, err := client.Selftest(strings.TrimRight(string(agent), "\r\n"), connection)
	if err != nil {
		return err
	}
	count := map[string]int{}
	for _, check := range got.Checks {
		count[check.Outcome]++
		c.printf("%-8s %s  %s\n", check.Outcome, check.Tool, check.Detail)
	}
	c.printf("%s: %s ran, %s held, %s failed, %s skipped, on %s; no write was tried\n", connection,
		strconv.Itoa(count["ok"]), strconv.Itoa(count["held"]), strconv.Itoa(count["failed"]), strconv.Itoa(count["skipped"]),
		clock.System{}.Now().Format("2006-01-02"))
	switch {
	case count["failed"] > 0:
		return fail(exitVerify, "selftest", errors.New("a read did not work"))
	case count["held"] > 0:
		return fail(exitHeld, "selftest", errors.New("held for approval"))
	case count["ok"] == 0:
		return fail(exitVerify, "selftest", errors.New("no read tool ran, so nothing was tried"))
	}
	return nil
}
