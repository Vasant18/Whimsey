package main

import (
	"fmt"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

// The image the Dockerfile builds for one target. Every file in it comes from
// a base image, the program, or a file of the repository; nothing else is
// accepted, so the SBOM can list all of it.
const imageTarget = "whimsey"

var pinnedRE = regexp.MustCompile(`^([a-z0-9][a-z0-9._/-]{0,127})(?::([A-Za-z0-9._-]{1,128}))?@sha256:([0-9a-f]{64})$`)

type imageRef struct{ ref, name, tag, digest string }

type imageFile struct {
	dst, src, sha string
	program       bool
}

// imageSpec is what the Dockerfile says its target holds.
type imageSpec struct {
	sha      string
	base     imageRef
	builders []imageRef
	files    []imageFile
}

type stage struct {
	name, from string
	body       []instruction
}

type instruction struct{ word, args string }

func parseRef(s string) (imageRef, error) {
	m := pinnedRE.FindStringSubmatch(s)
	if m == nil {
		return imageRef{}, fmt.Errorf("image %s is not named by a digest (name:tag@sha256:...)", show(s))
	}
	return imageRef{ref: s, name: m[1], tag: m[2], digest: m[3]}, nil
}

// instructions reads a Dockerfile as one instruction per line, with each
// continued line joined and each comment dropped.
func instructions(data []byte) ([]instruction, error) {
	if len(data) > maxDockerfile {
		return nil, fmt.Errorf("the Dockerfile is larger than %d bytes", maxDockerfile)
	}
	if err := clean("the Dockerfile", strings.ReplaceAll(strings.ReplaceAll(string(data), "\n", ""), "\t", "")); err != nil {
		return nil, err
	}
	var out []instruction
	var cur strings.Builder
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if cur.Len() == 0 && (line == "" || strings.HasPrefix(line, "#")) {
			continue
		}
		if cur.Len() > 0 && (line == "" || strings.HasPrefix(line, "#")) {
			continue
		}
		if rest, ok := strings.CutSuffix(line, "\\"); ok {
			cur.WriteString(rest + " ")
			continue
		}
		cur.WriteString(line)
		word, args, _ := strings.Cut(strings.TrimSpace(cur.String()), " ")
		out = append(out, instruction{strings.ToUpper(word), strings.TrimSpace(args)})
		cur.Reset()
	}
	if cur.Len() > 0 {
		return nil, fmt.Errorf("the Dockerfile ends inside a continued line")
	}
	return out, nil
}

var varRE = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)`)

func expand(s string, args map[string]string) (string, error) {
	var err error
	out := varRE.ReplaceAllStringFunc(s, func(m string) string {
		name := strings.Trim(m, "${}")
		v, ok := args[name]
		if !ok && err == nil {
			err = fmt.Errorf("the Dockerfile uses %s, which no ARG before the first FROM sets", show(name))
		}
		return v
	})
	return out, err
}

// parseDockerfile reads the Dockerfile at root and says what the image of the
// target holds. root is the build context: a COPY from it names a file in it.
func parseDockerfile(root string) (imageSpec, error) {
	data, err := readLimited(filepath.Join(root, "Dockerfile"), maxDockerfile)
	if err != nil {
		return imageSpec{}, err
	}
	ins, err := instructions(data)
	if err != nil {
		return imageSpec{}, err
	}
	args := map[string]string{}
	var stages []*stage
	for _, in := range ins {
		switch {
		case in.word == "ARG" && len(stages) == 0:
			k, v, _ := strings.Cut(in.args, "=")
			args[k] = v
		case in.word == "FROM":
			f := strings.Fields(in.args)
			s := &stage{}
			switch {
			case len(f) == 1:
			case len(f) == 3 && strings.EqualFold(f[1], "AS"):
				s.name = f[2]
			default:
				return imageSpec{}, fmt.Errorf("FROM %s is not the form FROM image [AS name]", show(in.args))
			}
			if s.from, err = expand(f[0], args); err != nil {
				return imageSpec{}, err
			}
			stages = append(stages, s)
		case len(stages) > 0:
			s := stages[len(stages)-1]
			s.body = append(s.body, in)
		}
	}
	spec := imageSpec{sha: sha(data)}
	var final *stage
	for _, s := range stages {
		if s.name == imageTarget {
			final = s
		}
	}
	if final == nil {
		return spec, fmt.Errorf("the Dockerfile has no target %s", imageTarget)
	}
	if spec.base, err = parseRef(final.from); err != nil {
		return spec, fmt.Errorf("the base of target %s: %v", imageTarget, err)
	}
	seen := map[string]bool{}
	for _, in := range final.body {
		switch in.word {
		case "USER", "ENV", "ENTRYPOINT", "CMD", "WORKDIR", "EXPOSE", "LABEL", "VOLUME", "ARG":
		case "RUN":
			if !strings.HasPrefix(in.args, "install -d ") {
				return spec, fmt.Errorf("target %s runs a command that makes content the SBOM does not list: only install -d is accepted", imageTarget)
			}
		case "COPY":
			f, err := copyOf(root, stages, in.args, &spec)
			if err != nil {
				return spec, err
			}
			if seen[f.dst] {
				return spec, fmt.Errorf("target %s copies to %s twice", imageTarget, show(f.dst))
			}
			seen[f.dst] = true
			spec.files = append(spec.files, f)
		default:
			return spec, fmt.Errorf("target %s uses %s, which this tool does not read", imageTarget, show(in.word))
		}
	}
	programs := 0
	for _, f := range spec.files {
		if f.program {
			programs++
		}
	}
	if programs != 1 {
		return spec, fmt.Errorf("target %s must copy the program from the build stage once", imageTarget)
	}
	return spec, nil
}

// copyOf reads one COPY of the target: the program from a build stage, or a
// file of the repository.
func copyOf(root string, stages []*stage, args string, spec *imageSpec) (imageFile, error) {
	var from string
	var rest []string
	for _, f := range strings.Fields(args) {
		switch {
		case strings.HasPrefix(f, "--from="):
			from = strings.TrimPrefix(f, "--from=")
		case strings.HasPrefix(f, "--chmod="):
		case strings.HasPrefix(f, "--"):
			return imageFile{}, fmt.Errorf("COPY option %s is not read by this tool", show(f))
		default:
			rest = append(rest, f)
		}
	}
	if len(rest) != 2 || !path.IsAbs(rest[1]) || strings.HasSuffix(rest[1], "/") {
		return imageFile{}, fmt.Errorf("COPY %s is not one source and one file path", show(args))
	}
	src, dst := rest[0], path.Clean(rest[1])
	if from != "" {
		var origin *stage
		for _, s := range stages {
			if s.name == from {
				origin = s
			}
		}
		if origin == nil || path.Base(src) != imageTarget {
			return imageFile{}, fmt.Errorf("COPY --from=%s %s is not the program of a build stage", show(from), show(src))
		}
		b, err := rootImage(stages, origin)
		if err != nil {
			return imageFile{}, err
		}
		spec.builders = append(spec.builders, b)
		return imageFile{dst: dst, src: "stage " + from, program: true}, nil
	}
	rel := path.Clean(src)
	if path.IsAbs(rel) || strings.HasPrefix(rel, "../") || !dataPathRE.MatchString(rel) {
		return imageFile{}, fmt.Errorf("COPY source %s is not a file inside the repository", show(src))
	}
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := noLinks(root, rel); err != nil {
		return imageFile{}, err
	}
	b, err := readLimited(full, maxDataFile)
	if err != nil {
		return imageFile{}, err
	}
	return imageFile{dst: dst, src: rel, sha: sha(b)}, nil
}

// rootImage follows FROM from one stage to the image it starts with.
func rootImage(stages []*stage, s *stage) (imageRef, error) {
	for range stages {
		var next *stage
		for _, o := range stages {
			if o.name == s.from {
				next = o
			}
		}
		if next == nil {
			r, err := parseRef(s.from)
			if err != nil {
				return r, fmt.Errorf("the builder of stage %s: %v", show(s.name), err)
			}
			return r, nil
		}
		s = next
	}
	return imageRef{}, fmt.Errorf("stage %s starts from itself", show(s.name))
}
