#!/usr/bin/env bash
set -eu
node "$(dirname "$0")/../plant-sample.mjs" env-doctor .
