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
# There is a hash for every Linux architecture of the golang image. dpkg names the
# architecture of the image, and the artifacts of jq have the same names. `uname -m`
# names the kernel: on a 64-bit host it is wrong for a 32-bit image.
#
# The Makefile passes GO_VERSION, which it reads from go.mod. Without it the
# name of the base image is not valid and the build fails.
ARG GO_VERSION
FROM golang:${GO_VERSION}

RUN set -eu; \
	version=1.8.2; \
	arch="$(dpkg --print-architecture)"; \
	case "$arch" in \
		amd64) \
			sha256=b1c22172dd303f3be49e935aa56aa48a8b7a46e0bc838b4997d3bb451495870f ;; \
		arm64) \
			sha256=8b85c817833814ddca00a144c33705546355afccf0cf39b188f3cdb48b852309 ;; \
		armhf) \
			sha256=78458244fb546469b4042e9e07cf78714ef6848895eb9515df76b4eb0b1dc992 ;; \
		i386) \
			sha256=ba996e8ce436973e2f39e2639405a37e8c81ba8c722b71c83996278ad0af16dd ;; \
		ppc64el) \
			sha256=0dba61281e525ced2111bc00c8bd8078100e8822c33bfb35feee95314bbeeea2 ;; \
		riscv64) \
			sha256=a96e5a78a7b2c5a0575bc2a10dda4b20d84efd8c02c8806539ee5f5e57603e8d ;; \
		s390x) \
			sha256=42b3306c786e3352e3097b8aa03ca0e5631bdc7a6bf133bb8ddd9e4b148d20c8 ;; \
		*) \
			echo "error: no pinned jq for $arch: add its SHA-256 here" >&2; \
			exit 1 ;; \
	esac; \
	curl -sSfL --proto '=https' --tlsv1.2 -o /tmp/jq \
		"https://github.com/jqlang/jq/releases/download/jq-${version}/jq-linux-${arch}"; \
	echo "${sha256}  /tmp/jq" | sha256sum -c -; \
	install -m 0755 /tmp/jq /usr/local/bin/jq; \
	rm /tmp/jq; \
	jq --version
