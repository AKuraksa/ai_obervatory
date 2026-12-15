# 0005 · Default-deny observation

Superseded by [ADR 0006](0006-organizational-enrollment.md). The following describes the earlier profile-only proposal.

Proposed, pending genuine enterprise validation. Require an exact top-frame origin, own extension sender, explicitly non-private tab, managed Enabled=true and ApprovedKey matching a separately provisioned local key. Missing data, an unreadable key or ambiguous policy fails closed for observation. Browsing remains independent. Disable incognito in the manifest. Abort listeners and pending sends on a managed change, require reload to resume. The content script can still be injected on allowed hosts before approval. Its initial check must not collect activity.

This binding narrows device-wide policy exposure but does not prove a work purpose or resist copied profiles. Do not rely on profile names or the mere presence of management. Require actual policy-source and isolation tests before any use beyond controlled synthetic fixtures.
