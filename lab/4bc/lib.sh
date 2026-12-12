#!/usr/bin/env bash
# 4bc/lib.sh - helpers for block 4bc. Reuses the R3 helpers.
# Source, do not run. Sets EVID to evidence/05-retests/4bc and BR to 4bc.
LAB="/opt/adcs-lab/lab"
BASE="/opt/adcs-lab"
. "$LAB/00-lab-vars.sh"
. "$LAB/r3/lib.sh"
BR="${BR:-4bc}"
EVID="$BASE/evidence/05-retests/4bc"
export BR EVID
mkdir -p "$EVID"
