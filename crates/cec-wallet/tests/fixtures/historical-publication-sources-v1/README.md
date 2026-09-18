# Historical privacy-test source fixtures

These fourteen public files are exact Git blobs selected by the unchanged v2/v3 scanner acceptance pins. The manifest records original paths, commits, hashes and lengths. The `.txt` suffix makes them inert data; tests never execute or compile them.

Historical admission tests copy or hash these bytes within synthetic fixtures. They must still reject changed source bytes. The active checkout and newer harness retain their own reviewed source identities; no historical result is relabeled and no old-profile runtime is enabled. Regenerate only through the retained `extract-historical-privacy-source-fixtures-01.py` evidence command, preserving the original failures.
