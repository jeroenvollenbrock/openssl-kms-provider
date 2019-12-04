#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
OPENSSL_CONF="${SCRIPT_DIR}/../openssl-kms.cnf"
OPENSSL_MODULES="${SCRIPT_DIR}/../../target/release"

# Set environment variables
export OPENSSL_CONF
export OPENSSL_MODULES
export OSSL_OS_LIB_EXT="dylib"

# Set default region if not set
if [ -z "$AWS_REGION" ]; then
    export AWS_REGION="${AWS_DEFAULT_REGION:-us-east-1}"
    echo "Using AWS region: $AWS_REGION"
fi