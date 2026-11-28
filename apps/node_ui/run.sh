#!/usr/bin/env bash

name="${1:?usage: <name> <run_id>}"
run_id="${2:?usage: <name> <run_id>}"

./build/linux/arm64/debug/bundle/ic_node_ui \
	--config ~/.ic-pw-demo/${run_id}/config/${name}.json
