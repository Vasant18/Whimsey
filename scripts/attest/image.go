package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"path"
	"strings"
)

func imageSBOMName(archive string) string {
	return strings.TrimSuffix(archive, ".tar.gz") + ".image.cdx.json"
}

func imageStatementName(archive string) string {
	return strings.TrimSuffix(archive, ".tar.gz") + ".image.intoto.json"
}

func ociPURL(r imageRef) string {
	q := url.Values{}
	q.Set("repository_url", r.name)
	if r.tag != "" {
		q.Set("tag", r.tag)
	}
	return "pkg:oci/" + url.PathEscape(path.Base(r.name)) + "@sha256%3A" + r.digest + "?" + q.Encode()
}

// buildImageSBOM describes the image that the Dockerfile builds for one
// archive's platform, from the build inputs: the base image by digest, the
// program that is in the archive, and the files the image takes from the
// repository. The packages inside the base image are not listed.
func buildImageSBOM(in sbomInput, spec imageSpec) ([]byte, error) {
	m := archiveRE.FindStringSubmatch(in.archive)
	if m == nil || m[1] != in.p.version || m[2] != "linux" {
		return nil, fmt.Errorf("%s is not a Linux archive of %s", show(in.archive), show(in.p.version))
	}
	if err := checkDigests(in); err != nil {
		return nil, err
	}
	var program imageFile
	for _, f := range spec.files {
		if f.program {
			program = f
		}
	}
	comps, deps, err := programParts(in, m[2], m[3], program.dst)
	if err != nil {
		return nil, fmt.Errorf("%s image: %v", show(in.archive), err)
	}
	base := component{Type: "container", BOMRef: "base", Name: spec.base.name, Version: spec.base.tag,
		PURL: ociPURL(spec.base), Hashes: sha256Hash(spec.base.digest),
		Properties: []property{{"whimsey:packages", "not listed"}}}
	comps = append(comps, base)
	depends := []dependency{deps, {Ref: "image", DependsOn: []string{"base", "main"}}}
	for _, f := range spec.files {
		if f.program {
			continue
		}
		ref := "file:" + f.dst
		comps = append(comps, component{Type: "file", BOMRef: ref, Name: f.dst, Hashes: sha256Hash(f.sha),
			Properties: []property{{"whimsey:source", f.src}}})
		depends[1].DependsOn = append(depends[1].DependsOn, ref)
	}
	about := component{Type: "container", BOMRef: "image", Name: imageTarget, Version: in.p.version,
		Properties: []property{{"whimsey:platform", m[2] + "/" + m[3]}, {"whimsey:dockerfile", spec.sha}}}
	doc := newBOM("image-sbom", in.p, serialOf("image-sbom", in.archiveSHA, spec.sha), about, comps, depends)
	return finish(in.archive+" image SBOM", doc)
}

// ociImage is what an OCI layout holds that a statement about it needs.
type ociImage struct {
	digest, arch string
	program      []byte
	files        map[string][]byte
}

type ociIndex struct {
	SchemaVersion int `json:"schemaVersion"`
	Manifests     []struct {
		MediaType string `json:"mediaType"`
		Digest    string `json:"digest"`
		Size      int64  `json:"size"`
		Platform  struct {
			OS           string `json:"os"`
			Architecture string `json:"architecture"`
		} `json:"platform"`
	} `json:"manifests"`
}

type ociManifest struct {
	SchemaVersion int       `json:"schemaVersion"`
	MediaType     string    `json:"mediaType"`
	Config        ociBlob   `json:"config"`
	Layers        []ociBlob `json:"layers"`
}

type ociBlob struct {
	MediaType string `json:"mediaType"`
	Digest    string `json:"digest"`
	Size      int64  `json:"size"`
}

func strictDecode(data []byte, v any, what string) error {
	d := json.NewDecoder(bytes.NewReader(data))
	if err := d.Decode(v); err != nil {
		return fmt.Errorf("%s: %v", what, err)
	}
	if _, err := d.Token(); err != io.EOF {
		return fmt.Errorf("%s: text after the document", what)
	}
	return nil
}

// readOCI reads an image built with `docker buildx build --output type=oci`.
// It checks every blob against its name, requires one image, and finds the
// wanted files as the layers leave them.
func readOCI(file string, want []string) (ociImage, error) {
	data, err := readLimited(file, maxArchive)
	if err != nil {
		return ociImage{}, err
	}
	blobs := map[string][]byte{}
	var index []byte
	r := tar.NewReader(&limited{r: bytes.NewReader(data), left: maxExpanded})
	for n := 0; ; n++ {
		if n >= maxEntries {
			return ociImage{}, fmt.Errorf("the image holds more than %d entries", maxEntries)
		}
		h, err := r.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return ociImage{}, fmt.Errorf("the image: %v", err)
		}
		name := path.Clean(strings.TrimPrefix(h.Name, "./"))
		if h.Typeflag != tar.TypeReg {
			continue
		}
		b, err := io.ReadAll(r)
		if err != nil {
			return ociImage{}, fmt.Errorf("the image: %v", err)
		}
		switch hex, ok := strings.CutPrefix(name, "blobs/sha256/"); {
		case name == "index.json":
			index = b
		case ok:
			if sha(b) != hex {
				return ociImage{}, fmt.Errorf("the image holds a blob whose digest is not its name")
			}
			blobs[hex] = b
		}
	}
	var idx ociIndex
	if err := strictDecode(index, &idx, "the image index"); err != nil {
		return ociImage{}, err
	}
	if len(idx.Manifests) != 1 {
		return ociImage{}, fmt.Errorf("the image index holds %d manifests, not 1: build with --provenance=false --sbom=false", len(idx.Manifests))
	}
	entry := idx.Manifests[0]
	hexOf := func(d string) (string, error) {
		h, ok := strings.CutPrefix(d, "sha256:")
		if !ok || !sha256RE.MatchString(h) || blobs[h] == nil {
			return "", fmt.Errorf("the image names a blob %s that it does not hold", show(d))
		}
		return h, nil
	}
	if entry.Platform.OS != "linux" || entry.Platform.Architecture == "" {
		return ociImage{}, fmt.Errorf("the image is not for Linux or has no architecture")
	}
	mh, err := hexOf(entry.Digest)
	if err != nil {
		return ociImage{}, err
	}
	var man ociManifest
	if err := strictDecode(blobs[mh], &man, "the image manifest"); err != nil {
		return ociImage{}, err
	}
	if man.MediaType != "application/vnd.oci.image.manifest.v1+json" || len(man.Layers) == 0 || len(man.Layers) > maxLayers {
		return ociImage{}, fmt.Errorf("the image manifest is not an OCI manifest of 1 to %d layers", maxLayers)
	}
	if _, err := hexOf(man.Config.Digest); err != nil {
		return ociImage{}, err
	}
	out := ociImage{digest: mh, arch: entry.Platform.Architecture, files: map[string][]byte{}}
	for _, l := range man.Layers {
		h, err := hexOf(l.Digest)
		if err != nil {
			return ociImage{}, err
		}
		if int64(len(blobs[h])) != l.Size {
			return ociImage{}, fmt.Errorf("a layer is not the size the manifest says")
		}
		if err := applyLayer(blobs[h], l.MediaType, want, out.files); err != nil {
			return ociImage{}, err
		}
	}
	return out, nil
}

// applyLayer lays one layer over the wanted files: a file replaces, a
// whiteout removes.
func applyLayer(blob []byte, mediaType string, want []string, files map[string][]byte) error {
	var src io.Reader = bytes.NewReader(blob)
	switch mediaType {
	case "application/vnd.oci.image.layer.v1.tar":
	case "application/vnd.oci.image.layer.v1.tar+gzip":
		z, err := gzip.NewReader(src)
		if err != nil {
			return fmt.Errorf("a layer: %v", err)
		}
		src = z
	default:
		return fmt.Errorf("a layer has the type %s, which this tool does not read", show(mediaType))
	}
	r := tar.NewReader(&limited{r: src, left: maxExpanded})
	for n := 0; ; n++ {
		if n >= maxEntries {
			return fmt.Errorf("a layer holds more than %d entries", maxEntries)
		}
		h, err := r.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("a layer: %v", err)
		}
		name := path.Clean("/" + h.Name)
		dir, base := path.Split(name)
		for _, w := range want {
			switch {
			case base == ".wh..wh..opq" && strings.HasPrefix(w, dir):
				delete(files, w)
			case strings.HasPrefix(base, ".wh.") && (w == dir+strings.TrimPrefix(base, ".wh.") || strings.HasPrefix(w, dir+strings.TrimPrefix(base, ".wh.")+"/")):
				delete(files, w)
			case name == w:
				if h.Typeflag != tar.TypeReg {
					return fmt.Errorf("the image holds %s, but not as a file", show(w))
				}
				b, err := io.ReadAll(io.LimitReader(r, maxBinary+1))
				if err != nil || int64(len(b)) > maxBinary {
					return fmt.Errorf("%s in the image is unreadable or too large", show(w))
				}
				files[w] = b
			case strings.HasPrefix(w, name+"/") && h.Typeflag != tar.TypeDir:
				delete(files, w)
			}
		}
	}
}
