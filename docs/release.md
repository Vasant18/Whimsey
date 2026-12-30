# Releases: checking, SBOM and provenance

Every release archive and every container image has a software bill of
materials (SBOM). Every release has a build provenance statement. A person who
has the release and the source can rebuild it and see that nothing in it was
changed.

## What a release holds

| File | What it is |
|---|---|
| `whimsey-<version>-<os>-<arch>.tar.gz` | the archive: the broker `whimsey`, the login helper `whimsey-login`, the documents, the examples |
| `whimsey-<version>-<os>-<arch>.cdx.json` | the SBOM of that archive, in CycloneDX 1.5 JSON |
| `whimsey-<version>-linux-<arch>.image.cdx.json` | the SBOM of the container image of that platform |
| `whimsey-<version>.intoto.json` | the provenance of the archives and the SBOMs, in the in-toto Statement v1 format with a SLSA provenance v1 predicate |
| `whimsey-<version>-linux-<arch>.image.intoto.json` | the provenance of the image of that platform, which names the image by digest |
| `SHA256SUMS` | the SHA-256 digest of every archive |

`make dist VERSION=v1.2.3 TAG=v1.2.3` writes the first four kinds into `dist/`.
The same commit, version and `SOURCE_DATE_EPOCH` give the same bytes. The SBOMs
and the provenance carry no wall-clock time: their time is the commit time.
`make dist` writes the SBOMs and the provenance only from a clean checkout,
because they name the commit. `TAG` is empty for a build from a commit that has
no tag.

`make image` writes the image statements. It needs `docker buildx` and the
result of `make dist`.

## The archive SBOM

The login helper is in the same archive as the broker, and not in an archive of
its own. It runs on another host than the broker, but it is built from the same
commit by the same command, and one archive, one `SHA256SUMS` line and one SBOM
per platform keep one thing to check. The second program is a second
`application` in the SBOM, not a second document.

One SBOM per archive. It lists:

- each program (`whimsey`, and `whimsey-login` when the archive holds it), with
  the SHA-256 of the binary that is in the archive and the file it is called;
- the Go release they were built with (`stdlib`);
- every Go module in each binary, with its version, from the binary's own build
  information, and the `go.sum` sum of each (`go:h1`). A module two programs
  share is listed once, and each program names the modules it depends on. A
  module whose sum is not in `go.sum`, or a module replaced by a local path,
  stops the build of the SBOM;
- every file compiled into a binary with `go:embed`, with its SHA-256. Only the
  packages that the program imports are read, starting at `cmd/whimsey` and at
  `cmd/whimsey-login`, so the files of the fake providers are not listed. Today
  this is the shipped policy, `policy/whimsey.toml`, and the helper embeds
  nothing;
- the archive itself, with its SHA-256, as the subject of the document.

The build settings of each binary are properties of the program. A binary that
was not built with `-trimpath` and `CGO_ENABLED=0`, that carries version control
data, or that was built for another system than its archive's name says, is
refused. So is a binary that does not carry the first 12 digits of the commit
that the provenance names, a binary of another Go release than the broker's, or
a file called `whimsey-login` that is not the program of `cmd/whimsey-login`
(the broker under the helper's name, for one). Every archive of a release holds
the same programs. An archive of a release made before the helper held only the
broker, and is read as before.

## The image SBOM

One SBOM per Linux archive, for the image that `Dockerfile` builds for the
target `whimsey`. It is made from the build inputs, so `make dist` writes it
before any image exists. It lists:

- the base image, by digest. The Dockerfile must name every base image and every
  build image by digest; a name with only a tag is refused;
- the broker, with the SHA-256 of the binary in the Linux archive of that
  platform, and where it is in the image. The image holds the broker only: the
  helper runs beside an MCP client, so it is not in the image and not in this
  SBOM;
- the Go release, the Go modules and the embedded files, as in the archive SBOM;
- each file that the Dockerfile copies from the repository, with its SHA-256.

The tool reads the final stage of the Dockerfile and accepts only what it can
list: `COPY` of the program from a build stage, `COPY` of one file of the
repository, `RUN install -d`, and settings such as `USER` and `ENTRYPOINT`. Any
other command in the final stage, such as `apk add` or `ADD`, stops the build of
the SBOM, because the image would then hold content the SBOM does not list.

The SBOM does not list the packages inside the base image. It says so in the
`whimsey:packages` property of the base image. A scanner run on the built image
can list them; this page does not claim it.

## The provenance

The release statement names each archive and each SBOM, image SBOMs included, by
SHA-256. It records the repository, the tag (when there is one), the commit, the
version, the source date epoch, the Go release, the build settings common to
every binary, the platforms, the programs each archive holds, and the digests of `go.mod`, `go.sum` and the
Dockerfile, with the base image and the build image by digest. The build type is
`make dist`.

The image statement names one image, by registry name and digest, and the
platform. It records the same commit, tag and epoch, the Dockerfile, the base
image and the build image, and the digest of the archive whose program the image
holds and of the image SBOM. The build type is `make image`.

Every output is checked for two things before it is written: no folder of the
build machine (`/Users/...`, `/home/...`, a temporary folder, a Windows user
path) and nothing shaped like a secret. A build that carries one is refused, and
the message says which rule matched and where, not the text.

### Builder

The builder is the release workflow, `.github/workflows/release.yml`, running on
GitHub. A statement made on another machine names the same builder: only the
signature of the workflow tells them apart.

### Build type

`make dist`: the Makefile target that builds the programs of each archive
(`whimsey` and `whimsey-login`) with `CGO_ENABLED=0 go build -trimpath
-buildvcs=false`, packs them, and writes the SBOMs and the release statement.

### Image build type

`make image`: `docker buildx build --no-cache --target whimsey --provenance=false
--sbom=false --output type=oci,rewrite-timestamp=true`, then the statement made
from the OCI file. `rewrite-timestamp` sets every file time in the layers to the
commit time, so two builds give one digest.

## Checking a release

You need `git`, `make`, `sh`, the Go release the provenance names, and the Go
modules in your module cache.

```
make verify-release REF=v1.2.3 RELEASE=path/to/the/release/files
```

`REF` is the tag. For a release built from a commit with no tag, use the commit.
The rebuild runs the Makefile and the Go build of that checkout, so check only a
tag of a repository you trust. The check does not use the `whimsey` program. It:

1. clones the repository into a temporary folder and checks out `REF`;
2. requires the provenance to name that commit and that tag;
3. runs `make dist` there, from an empty build cache, with the version and the
   epoch the provenance names, with `GOPROXY=off`;
4. if the release has image statements, runs `make image` there for every Linux
   platform, with the image name the statements give;
5. makes the SBOMs and the provenance again from the release's archives and the
   checkout, and requires the files in `RELEASE` to be those, byte for byte;
6. compares the archives, `SHA256SUMS`, the SBOMs and every statement of the
   rebuild with the release, byte for byte. For an image this means the digest
   of the rebuilt image is the digest the release names.

It exits with a status other than 0 on any difference, and says which files
differ. Altering one archive, one SBOM or a statement, removing an SBOM or an
image statement, or changing the digests to agree with a changed archive, is
each caught: the last one by the rebuild. A different Go release gives different
archives, so a mismatch with another Go release is expected; the check warns
when it sees one. Set `VERIFY_GOCACHE` to a folder to reuse a build cache and run
faster.

The archive steps open no network connection. The image step does: Docker pulls
the base images and the Go modules. `VERIFY_IMAGES=skip` leaves the image
rebuild out; the check then says so, and compares the image statements with the
release only. A release that has no image statement is checked without an image,
and the check says that too.

## What the image rebuild shows

The image is built with the base images named by digest, the build flags of the
archives, no build cache, and file times set to the commit time. On one machine,
from a fresh clone, `make image` and then `make verify-release` each built the
image for `linux/amd64` and `linux/arm64` with no cache, and the two builds gave
the same digest for each platform. The `linux/amd64` image was built under
emulation on an arm64 machine. The program in each image was byte for byte the
program of the archive. The image check in CI and in `make verify-release`
rests on this: the program in the image must be the program in the archive, and
the policy file must be the file of the source.

What the rebuild does not show: the layers of the base image come from the
registry and are trusted by their digest. A new digest for a base image is a
change to the Dockerfile that a person reviews. The first line of the
Dockerfile, `# syntax=docker/dockerfile:1`, makes Docker fetch the Dockerfile
front end by a tag, which is not a digest; it is an input the statements do not
pin.

## Signing and publishing

`.github/workflows/release.yml` builds a pushed tag, runs the check above for
the archives, builds and pushes the image of each Linux platform on a runner of
that architecture, requires the pushed digest to be the digest in the image
statement, signs the statements and the SBOMs as GitHub artifact attestations,
and leaves a draft release for the owner. After a release is published, check a
file with:

```
gh attestation verify whimsey-v1.2.3-linux-arm64.tar.gz --repo Vasant18/Whimsey \
    --predicate-type https://slsa.dev/provenance/v1
```

## What is checked and what is not

Checked by tests on a machine: the SBOMs and the statements are the same bytes
every time; they match golden files; an altered archive, SBOM or statement
fails; no machine path or secret-shaped text reaches them; a Dockerfile that
would put unlisted content in the image is refused; and `make verify-release`
rebuilds a release from a commit and fails on each alteration. The image path of
the script is tested with a stand-in for `docker`, so the Makefile target, the
script and the comparison run, but not a real image build.

Checked by hand once, on one machine, with real Docker: the build and the
rebuild of both images, as described above. A second machine, and a Docker other
than Docker Desktop, have not been tried.

Not done until the owner or CI acts:

- The workflow has never run. The repository's Actions are blocked by the
  account's billing lock, so no signature exists yet.
- The signing identity is the workflow's. Who may push a release tag, the
  registry the image goes to, and any stronger signature (for example an
  organisation's own key) are the owner's decisions. Signed archives and images
  are a separate part.
- A check from a real tag has not been made; it needs a tag pushed by the owner
  and the draft release downloaded.
- The image statement names the image by the digest of the rebuild. Whether the
  image in the registry has that digest is checked by the workflow when it
  pushes, not by `verify-release`.
- The image SBOM does not list the packages in the base image.
- The images are per platform. A tag that joins them into one multi-platform
  image is not attested.
- The SBOM lists the Go modules, the Go release and the embedded data files of
  both programs. It does not list the documents and examples in the archive,
  which are not code.
- The helper has no container image. It is for the host of an MCP client, which
  is a person's machine or a client's own container, and a person gets it from
  the archive.
