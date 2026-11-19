# Remediation and inventory workflows

## Review a fix against recorded evidence

In **Operations → Work queue**, open a built-in TCP exposure or expired TLS
certificate case and select **Review recorded fix**. Describe the applied
change and choose a completed local scan that started after the finding was
recorded. The review reads retained scan data.

- TCP exposure requires an explicit connection refusal at the same literal IP
  and port. Silence, errors and absence from the service list are inconclusive.
- Expired TLS certificate verification requires a recorded certificate at the
  same IP and port, valid at observation and still within its validity dates at
  review. This checks dates, not certificate trust or disabled TLS versions.
- A positive observation in a later scan prevents closure. If the same
  finding returns after a verified closure, the existing case reopens.

The case records the operator's change description, both evidence summaries,
and the verification scan. Manual disposition and targeted verification remain
available independently.

## Review an address change

In **Operations → Asset profiles**, review identity suggestions built from
recorded SSH keys, MAC addresses, and certificates. Compare the source scans
before linking an address to an existing profile. A certificate alone cannot
authorize a link, and conflicting profile ownership or SSH evidence requires
review. A linked address inherits the profile's owner and business context
while historical observations retain their original endpoints. Unlink the
address from the profile to reverse the association.

## Review coverage gaps

Import the expected asset CSV from **Assurance → Coverage worklist** or
**Inventory reconciliation**. Filter gaps by environment, criticality or
recorded reason. The worklist prioritizes critical and production assets and
uses a 30-day freshness threshold. It distinguishes silence, refusal,
unreachable probes, resolution errors, explicit authentication failures,
exclusions, and missing observations. Open the source scan or review the
inventory mapping from the affected row.

## Group work by a shared change

In **Operations → Work queue**, set the same **Shared change label** on cases
that an operator has confirmed can be handled together. Use a specific
deployment, patch or change identifier. **Operations → Remediation** lists
active groups and shows asset counts, the highest case priority, deadlines,
owners and the reasons behind the member scores. Linking two addresses to the
same asset profile counts them as one asset in the group. Each case retains
its own decision and evidence.
