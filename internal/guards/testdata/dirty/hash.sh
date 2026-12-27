#!/bin/sh
# A fixture for the fail-open scanner: a "#" that does not start a comment does
# not hide the exit-swallow after it.
set -u

echo "#" || true

[ $# -eq 0 ] || true

echo "${#list[@]}" || true

echo ' # ' || true

echo "a \" # b" || true

echo \# || true
