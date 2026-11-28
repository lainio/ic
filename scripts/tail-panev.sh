#!/usr/bin/env bash

NAME="${1:?USAGE: <name> <run_id>}"
RUN_ID="${2:?USAGE: <name> <run_id>}"

source "$HOME/aws/tool-functions.sh"

tail_panev "$HOME/.ic-pw-demo/$RUN_ID/logs/$NAME.stderr"
