"""modules/secure-bucket/admin_lock_actions.json, the named source for the admin lock.

main.tf builds the lock's Deny statements from this file, and the terraform test run
admin_lock_denies_everyone_but_the_named_roles compares the planned policy with it.
These tests check the file itself.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE = json.loads((ROOT / "modules" / "secure-bucket" / "admin_lock_actions.json").read_text(encoding="utf-8"))

DENIED = [e["action"] for e in SOURCE["denied"]]
NOT_DENIED = [e["action"] for e in SOURCE["not_denied"]]

# Every non-read action on the bucket resource in AWS's S3 service reference, as read
# on 2026-11-16 (Put*/Delete* plus the other non-read verbs). The file must classify
# each one, either way, so a new action is a visible decision.
REFERENCE_BUCKET_WRITE_ACTIONS = {
    "s3:" + name
    for name in (
        "DeleteBucket DeleteBucketMetadataTableConfiguration DeleteBucketPolicy DeleteBucketWebsite "
        "PutAccelerateConfiguration PutAnalyticsConfiguration PutBucketAbac PutBucketAcl PutBucketCORS "
        "PutBucketLogging PutBucketNotification PutBucketObjectLockConfiguration PutBucketOwnershipControls "
        "PutBucketPolicy PutBucketPublicAccessBlock PutBucketRequestPayment PutBucketTagging "
        "PutBucketVersioning PutBucketWebsite PutEncryptionConfiguration PutIntelligentTieringConfiguration "
        "PutInventoryConfiguration PutLifecycleConfiguration PutMetricsConfiguration PutReplicationConfiguration "
        "AllowVendedLogDeliveryForResource CreateBucket CreateBucketMetadataTableConfiguration PauseReplication "
        "TagResource UntagResource UpdateBucketMetadataAnnotationTableConfiguration "
        "UpdateBucketMetadataInventoryTableConfiguration UpdateBucketMetadataJournalTableConfiguration"
    ).split()
}

# What the S3 logging guide says a log destination must not have, plus the controls
# this module exists to keep. Each must be denied.
MUST_BE_DENIED = {
    "s3:PutBucketRequestPayment",  # Requester Pays stops log delivery
    "s3:PutBucketObjectLockConfiguration",  # Object Lock stops log delivery
    "s3:PutEncryptionConfiguration",  # SSE-KMS on the destination stops log delivery
    "s3:PutBucketLogging",
    "s3:PutBucketPolicy",
    "s3:DeleteBucketPolicy",
    "s3:PutBucketPublicAccessBlock",
    "s3:PutBucketOwnershipControls",
    "s3:PutBucketVersioning",
    "s3:PutLifecycleConfiguration",
    "s3:PutReplicationConfiguration",
    "s3:DeleteBucket",
}


def test_every_reference_action_is_classified_exactly_once():
    assert len(DENIED) == len(set(DENIED))
    assert len(NOT_DENIED) == len(set(NOT_DENIED))
    assert not set(DENIED) & set(NOT_DENIED)
    assert set(DENIED) | set(NOT_DENIED) == REFERENCE_BUCKET_WRITE_ACTIONS


def test_logging_breakers_and_core_controls_are_denied():
    assert MUST_BE_DENIED <= set(DENIED)


def test_every_entry_says_why():
    for entry in SOURCE["denied"] + SOURCE["not_denied"]:
        assert re.fullmatch(r"s3:[A-Za-z]+", entry["action"]), entry
        assert len(entry["why"]) >= 20, entry


def test_main_tf_list_is_exactly_the_files_denied_list():
    """main.tf keeps a literal copy, because Checkov's HCL evaluator cannot read file().
    The copy must match the source of record exactly: no action added, none dropped."""
    main = (ROOT / "modules" / "secure-bucket" / "main.tf").read_text(encoding="utf-8")
    block = re.search(r"bucket_config_actions = \[(.*?)\]", main, re.DOTALL)
    assert block, "bucket_config_actions list not found in main.tf"
    literal = re.findall(r'"(s3:[A-Za-z]+)"', block.group(1))
    assert len(literal) == len(set(literal))
    assert set(literal) == set(DENIED)
