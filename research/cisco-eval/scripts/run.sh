#!/bin/bash
# Run a command with an empty environment (no user keys), a fake HOME, and the netguard tripwire.
E=/private/tmp/claude-501/s/761364573284/scratchpad/cisco-eval
exec env -i HOME=$E/home LANG=en_US.UTF-8 TERM=dumb COLUMNS=200 PATH=$E/venv/bin:/usr/bin:/bin \
  PYTHONPATH=$E/netguard ${LITELLM_LOCAL_MODEL_COST_MAP:+LITELLM_LOCAL_MODEL_COST_MAP=$LITELLM_LOCAL_MODEL_COST_MAP} NETGUARD_LOG=${NETGUARD_LOG:-$E/out/net.log} NETGUARD_BLOCK=${NETGUARD_BLOCK:-1} "$@"
