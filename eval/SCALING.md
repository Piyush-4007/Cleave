# Scaling (v2 phase A1, 23 Dec 2026)

Two separate questions: how long analysis takes as an account grows, and how long reading a
real account takes.

## Analysis, synthetic accounts

`python -m cleave.benchmark.scale 310 1000 2500 5000` (one planted path per ~60 resources,
seed 1, one laptop core).

| Resources | Planted | Graph | Search | Everything after the graph | Peak memory | Recall | Precision |
|---|---|---|---|---|---|---|---|
| 320 | 5 | 0.01 s | 0.01 s | 0.13 s | 46 MB | 1.0 | 1.0 |
| 1,034 | 16 | 0.05 s | 0.08 s | 0.26 s | 57 MB | 1.0 | 1.0 |
| 2,586 | 41 | 0.33 s | 0.28 s | 0.55 s | 77 MB | 1.0 | 1.0 |
| 5,172 | 83 | 0.93 s | 0.92 s | 1.49 s | 141 MB | 1.0 | 1.0 |

"Everything after the graph" is the whole product path: search, ranking, findings, minimum cut
and the check that the cut is complete. It includes the search column.

**The bottleneck was building the graph:** 10.55 s at 5,171 resources, growing with
principals × roles, because every principal was asked whether it could pass every role.
Principals that cannot pass any role are now skipped. The edges are identical (compared by hash
on three accounts). Graph building is still the part that grows fastest.

## Is the minimum cut still right when there are more routes than are listed?

The search lists at most 5 routes per (source, target) pair. At 5,000 resources every pair
reaches that limit, so a cut computed from the listed routes alone could miss one. The cut is
now checked: remove its edges, search again, and if anything is still reachable, add those
routes and cut again. On all four accounts the first cut was already complete
(`unlisted_routes` = 0). A fixture with nine parallel routes shows the case where it was not.

The merge gate had the matching weakness, in both directions: a new route could be crowded out
of the list by older ones, and removing a listed route could make an old one look new. It now
compares routes with the graphs themselves instead of comparing two lists.

## Reading a live account

One real account, `us-east-1`, 1,310 resources deployed for the test (300 users, 300 roles, 250
policies, 60 buckets, 100 security groups and their inline policies), all free, destroyed after.

| | IAM collector | Whole scan |
|---|---|---|
| One call per principal and policy | 66 s | 70 s |
| Bulk read (`iam:GetAccountAuthorizationDetails`) | 24 s | 26 s |

Both methods returned the same 879 records, field for field. The remaining IAM time is one
access-key call per user, which has no bulk form.

## Limits of this evidence

- The synthetic accounts are IAM, S3 and security groups; a real 5,000-resource account has a
  different mix.
- The live run is one account in one region, and 1,310 resources, not 5,000.
- Recall and precision are against planted paths in generated accounts.
