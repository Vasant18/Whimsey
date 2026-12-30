package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func dockerRoot(t *testing.T, dockerfile string) string {
	t.Helper()
	root := t.TempDir()
	put(t, filepath.Join(root, "Dockerfile"), dockerfile)
	put(t, filepath.Join(root, "policy/whimsey.toml"), "policy")
	return root
}

func TestParseDockerfileOfTheFixture(t *testing.T) {
	spec, err := parseDockerfile(dockerRoot(t, testDockerfile))
	if err != nil {
		t.Fatal(err)
	}
	if spec.base.name != "alpine" || spec.base.tag != "3.22" || spec.base.digest != strings.Repeat(baseDigest, 32) {
		t.Errorf("base: %+v", spec.base)
	}
	if len(spec.builders) != 1 || spec.builders[0].name != "golang" || spec.builders[0].tag != "1.27.4-alpine" || spec.builders[0].digest != strings.Repeat(builderDigest, 32) {
		t.Errorf("builders: %+v", spec.builders)
	}
	if len(spec.files) != 2 || !spec.files[0].program || spec.files[0].dst != "/usr/local/bin/whimsey" ||
		spec.files[1].dst != "/usr/share/whimsey/policy.toml" || spec.files[1].src != "policy/whimsey.toml" || spec.files[1].sha != sum([]byte("policy")) {
		t.Errorf("files: %+v", spec.files)
	}
	if spec.sha != sum([]byte(testDockerfile)) {
		t.Error("the Dockerfile digest is not the digest of its bytes")
	}
}

func TestTheRealDockerfileIsPinnedAndAccounted(t *testing.T) {
	spec, err := parseDockerfile("../..")
	if err != nil {
		t.Fatal(err)
	}
	if spec.base.name != "alpine" || len(spec.base.digest) != 64 || len(spec.builders) != 1 || spec.builders[0].name != "golang" {
		t.Errorf("%+v", spec)
	}
	var dsts []string
	for _, f := range spec.files {
		dsts = append(dsts, f.dst)
	}
	if strings.Join(dsts, " ") != "/usr/local/bin/whimsey /usr/share/whimsey/policy.toml" {
		t.Errorf("files of the image: %v", dsts)
	}
}

func TestDockerfileRefusals(t *testing.T) {
	good := testDockerfile
	cases := map[string]func(string) string{
		"a base named by tag only": func(s string) string {
			return strings.Replace(s, "FROM alpine:${ALPINE_VERSION}@${ALPINE_DIGEST} AS whimsey", "FROM alpine:${ALPINE_VERSION} AS whimsey", 1)
		},
		"a builder named by tag only": func(s string) string {
			return strings.Replace(s, "FROM golang:${GO_VERSION}-alpine@${GO_DIGEST} AS build", "FROM golang:${GO_VERSION}-alpine AS build", 1)
		},
		"a short digest": func(s string) string {
			return strings.Replace(s, "ARG ALPINE_DIGEST=sha256:"+strings.Repeat(baseDigest, 32), "ARG ALPINE_DIGEST=sha256:1111", 1)
		},
		"a variable no ARG sets": func(s string) string {
			return strings.Replace(s, "@${ALPINE_DIGEST} AS whimsey", "@${NOT_SET} AS whimsey", 1)
		},
		"a final stage that starts from another stage": func(s string) string {
			return strings.Replace(s, "FROM alpine:${ALPINE_VERSION}@${ALPINE_DIGEST} AS whimsey", "FROM build AS whimsey", 1)
		},
		"a package added in the final stage": func(s string) string {
			return strings.Replace(s, "USER 65532:65532", "RUN apk add --no-cache curl\nUSER 65532:65532", 1)
		},
		"a command that makes files in the final stage": func(s string) string {
			return strings.Replace(s, "USER 65532:65532", "RUN echo x > /usr/share/x\nUSER 65532:65532", 1)
		},
		"an ADD in the final stage": func(s string) string {
			return strings.Replace(s, "USER 65532:65532", "ADD policy/whimsey.toml /x\nUSER 65532:65532", 1)
		},
		"a copy from a stage that does not exist": func(s string) string {
			return strings.Replace(s, "COPY --from=build /out/whimsey", "COPY --from=nowhere /out/whimsey", 1)
		},
		"a copy from an image": func(s string) string {
			return strings.Replace(s, "COPY --from=build /out/whimsey", "COPY --from=alpine:3.22 /out/whimsey", 1)
		},
		"a copy of something that is not the program from a stage": func(s string) string {
			return strings.Replace(s, "COPY --from=build /out/whimsey /usr/local/bin/whimsey", "COPY --from=build /etc/passwd /usr/local/bin/whimsey", 1)
		},
		"no program": func(s string) string {
			return strings.Replace(s, "COPY --from=build /out/whimsey /usr/local/bin/whimsey\n", "", 1)
		},
		"two programs": func(s string) string {
			return strings.Replace(s, "USER 65532:65532", "COPY --from=build /out/whimsey /usr/local/bin/other\nUSER 65532:65532", 1)
		},
		"two copies to one path": func(s string) string {
			return strings.Replace(s, "USER 65532:65532", "COPY policy/whimsey.toml /usr/share/whimsey/policy.toml\nUSER 65532:65532", 1)
		},
		"a copy from outside the repository": func(s string) string {
			return strings.Replace(s, "COPY policy/whimsey.toml", "COPY ../whimsey.toml", 1)
		},
		"a copy of a file that is not there": func(s string) string {
			return strings.Replace(s, "COPY policy/whimsey.toml", "COPY policy/missing.toml", 1)
		},
		"a copy of a folder": func(s string) string {
			return strings.Replace(s, "COPY policy/whimsey.toml /usr/share/whimsey/policy.toml", "COPY policy /usr/share/whimsey/", 1)
		},
		"a copy of two sources": func(s string) string {
			return strings.Replace(s, "COPY policy/whimsey.toml /usr/share/whimsey/policy.toml", "COPY policy/whimsey.toml policy/whimsey.toml /usr/share/whimsey/policy.toml", 1)
		},
		"a copy with an option this tool does not read": func(s string) string {
			return strings.Replace(s, "COPY policy/whimsey.toml", "COPY --link policy/whimsey.toml", 1)
		},
		"a copy to a relative path": func(s string) string {
			return strings.Replace(s, "/usr/share/whimsey/policy.toml", "share/policy.toml", 1)
		},
		"an instruction this tool does not read": func(s string) string {
			return strings.Replace(s, "USER 65532:65532", "ONBUILD RUN id\nUSER 65532:65532", 1)
		},
		"no final stage": func(s string) string { return strings.Replace(s, "AS whimsey", "AS other", 1) },
		"a FROM with extra words": func(s string) string {
			return strings.Replace(s, "AS whimsey", "AS whimsey extra", 1)
		},
		"a continued line that never ends": func(s string) string { return s + "RUN install -d /x \\\n" },
		"a character that is not printable ASCII": func(s string) string {
			return strings.Replace(s, "USER 65532:65532", "LABEL a=\"\u2800\"\nUSER 65532:65532", 1)
		},
		"an escape sequence": func(s string) string {
			return strings.Replace(s, "USER 65532:65532", "LABEL a=\"\x1b[2J\"\nUSER 65532:65532", 1)
		},
		"a file that is too large": func(s string) string { return s + "#" + strings.Repeat("x", maxDockerfile) + "\n" },
	}
	for name, f := range cases {
		t.Run(name, func(t *testing.T) {
			text := f(good)
			if text == good {
				t.Fatal("the case changed nothing")
			}
			if spec, err := parseDockerfile(dockerRoot(t, text)); err == nil {
				t.Errorf("accepted %s: %+v", name, spec)
			}
		})
	}
	t.Run("a link as the copied file", func(t *testing.T) {
		root := dockerRoot(t, good)
		os.Remove(filepath.Join(root, "policy/whimsey.toml"))
		put(t, filepath.Join(root, "elsewhere.toml"), "x")
		if err := os.Symlink(filepath.Join(root, "elsewhere.toml"), filepath.Join(root, "policy/whimsey.toml")); err != nil {
			t.Skip(err)
		}
		if _, err := parseDockerfile(root); err == nil {
			t.Error("accepted a link")
		}
	})
	t.Run("a link in the middle of the copied path", func(t *testing.T) {
		root := dockerRoot(t, good)
		os.RemoveAll(filepath.Join(root, "policy"))
		put(t, filepath.Join(root, "elsewhere/whimsey.toml"), "x")
		if err := os.Symlink(filepath.Join(root, "elsewhere"), filepath.Join(root, "policy")); err != nil {
			t.Skip(err)
		}
		if _, err := parseDockerfile(root); err == nil {
			t.Error("accepted a link")
		}
	})
	t.Run("no Dockerfile", func(t *testing.T) {
		if _, err := parseDockerfile(t.TempDir()); err == nil {
			t.Error("accepted a missing Dockerfile")
		}
	})
}

func TestDockerfileAcceptsWhatItShould(t *testing.T) {
	cases := map[string]func(string) string{
		"a comment inside a continued line": func(s string) string {
			return strings.Replace(s, "\t/var/lib/whimsey /etc/whimsey", "\t# the folders\n\t/var/lib/whimsey /etc/whimsey", 1)
		},
		"a copy with a mode": func(s string) string { return strings.Replace(s, "COPY policy", "COPY --chmod=644 policy", 1) },
		"lower case instructions": func(s string) string {
			return strings.Replace(s, "USER 65532:65532", "user 65532:65532", 1)
		},
	}
	for name, f := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := parseDockerfile(dockerRoot(t, f(testDockerfile))); err != nil {
				t.Errorf("refused %s: %v", name, err)
			}
		})
	}
}
