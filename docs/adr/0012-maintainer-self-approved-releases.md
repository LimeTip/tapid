# Maintainer self-approved releases

This decision amends [ADR 0007](0007-one-candidate-one-release-approval.md). It removes only the requirement that the `stable-release` approver differ from the actor who started the release run.

ADR 0007 required an independent reviewer and GitHub's "Prevent self-review" setting. That rule assumed a second trusted operator: an automated release agent ran around the clock and a human approved its candidates. That agent no longer runs releases. Tapid has one maintainer, so the independence rule cannot be satisfied and blocks every release.

The maintainer may now start a release, by merging the release PR or dispatching a recovery run, and approve the same `stable-release` deployment. The policy checker no longer requires "Prevent self-review", and authorization evidence no longer rejects a reviewer who matches the run's actor or triggering actor. Both settings remain acceptable if a second maintainer joins.

Every other safeguard is unchanged. A required `stable-release` reviewer must still exist and must approve as a human user, not a bot. Administrator bypass stays disabled on both environments, and both remain restricted to `main`. The candidate summary is still shown before approval, and approval still binds the source commit, notes, archive and installer bytes, and crate plan. Signing secrets stay in the protected environment. Required CI and CodeQL, release intent freshness, tag and version checks, native asset verification, public smoke tests, and registry read-back still gate each irreversible step. New recovery runs still require fresh approval.

The approval no longer provides separation of duties. It remains a deliberate human checkpoint on the exact candidate, and it prevents a release from starting by merge alone. Someone who controls the maintainer's GitHub account can now start and approve a release without involving a second person. Account security (hardware-key 2FA, no long-lived personal tokens with workflow scope) carries that risk. Reinstate independent review by re-enabling "Prevent self-review" and adding a second reviewer when another trusted maintainer is available.
