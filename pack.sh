#!/bin/bash
set -e
cd "$(dirname "$0")"
T="botnet_v4_$(date +%Y%m%d_%H%M).tar.gz"
tar czf "/root/$T" --exclude='*/node_modules' --exclude='*.db*' --exclude='*.pid' .
echo "/root/$T"
