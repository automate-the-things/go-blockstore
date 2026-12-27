# The image `make test-container` runs the unit suite in: the stock golang image
# and jq, nothing else.
#
# The tests in internal/guards run shell steps of .github/workflows/ci.yml, and
# those steps call jq. The golang image has bash, git and curl, and no jq.
#
# jq is PINNED and checked the way scripts/install-shellcheck.sh does it: the
# release artifact of one exact version, and its SHA-256 recorded here, under
# review, not fetched from the place the bytes come from. Not `apt-get install
# jq`, which gives whatever the archive ships that day. The version and the
# hashes move together, in one commit.
#
# The Makefile passes GO_VERSION, which it reads from go.mod. Without it the
# name of the base image is not valid and the build fails.
ARG GO_VERSION
FROM golang:${GO_VERSION}

RUN set -eu; \
	version=1.8.2; \
	case "$(uname -m)" in \
		x86_64) \
			artifact=jq-linux-amd64; \
			sha256=b1c22172dd303f3be49e935aa56aa48a8b7a46e0bc838b4997d3bb451495870f ;; \
		aarch64) \
			artifact=jq-linux-arm64; \
			sha256=8b85c817833814ddca00a144c33705546355afccf0cf39b188f3cdb48b852309 ;; \
		*) \
			echo "error: no pinned jq for $(uname -m): add its artifact and SHA-256 here" >&2; \
			exit 1 ;; \
	esac; \
	curl -sSfL --proto '=https' --tlsv1.2 -o /tmp/jq \
		"https://github.com/jqlang/jq/releases/download/jq-${version}/${artifact}"; \
	echo "${sha256}  /tmp/jq" | sha256sum -c -; \
	install -m 0755 /tmp/jq /usr/local/bin/jq; \
	rm /tmp/jq; \
	jq --version
