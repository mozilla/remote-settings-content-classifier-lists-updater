#!/bin/bash

set -e

get_env_var() {
    local var_name="$1"
    local value="${!var_name}"

    if [ -z "$value" ]; then
        echo "Error: environment variable '$var_name' not set" >&2
        return 1
    else
        echo "$value"
    fi
}

# The environment selects which config file to deploy. Must be one of
# "dev", "stage", or "prod", matching a config/<environment>.yaml file.
ENVIRONMENT=$(get_env_var "ENVIRONMENT")

# The bearer authorization token for the Remote Settings server.
AUTHORIZATION=$(get_env_var "AUTHORIZATION")

# Whether to run in dry-run mode. Set to any non-empty value to enable.
DRY_RUN="${DRY_RUN:-}"

case "$ENVIRONMENT" in
    dev|stage|prod) ;;
    *)
        echo "Error: ENVIRONMENT must be one of: dev, stage, prod (got '$ENVIRONMENT')" >&2
        exit 1
        ;;
esac

# Execute the command
rs-cc-lists-updater --config "config/${ENVIRONMENT}.yaml" \
    --auth-token "$AUTHORIZATION" ${DRY_RUN:+--dry-run}
