#!/bin/bash
cd /mnt/d/Project_workspace/JS_SCANNER || exit 1
cargo test -p jsscan-server --lib agent_loop >> agent-test.log 2>&1
echo "AGENT_TEST_EXIT=$?" >> agent-test.log
