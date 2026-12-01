# Azure Audit

A local, read-only web app that audits an Azure subscription against a security and cost checklist,
per resource group, and exports the result as a formatted Excel sheet.

It answers the questions of an Azure audit workbook (networks, databases, storage, compute,
identity, key vaults, edge, data protection, optimizations), adds Defender for Cloud findings,
cost and usage, a network map, and a history of what changed between runs.

> **It never changes anything in Azure.** Every call either reads (GET) or runs a read-only query.
> The server only answers GET requests from your own machine.

---

## Contents

1. [Quick start](#quick-start)
2. [Safety model](#safety-model)
3. [How it works](#how-it-works)
4. [Tech stack and why](#tech-stack-and-why)
5. [Features](#features)
6. [The checks](#the-checks)
7. [Exports](#exports)
8. [What is stored where](#what-is-stored-where)
9. [Project layout](#project-layout)
10. [Tests](#tests)
11. [Adding a check](#adding-a-check)
12. [Limits and known gaps](#limits-and-known-gaps)

---

## Quick start

Requirements: **Node.js 18 or newer** (uses the built-in `fetch` and `node:test`) and the **Azure CLI**.

```powershell
az login
node server.js
```

Open <http://localhost:4173>, pick a subscription, tick the resource groups (one column each), and press **Run audit**.

- Set the `PORT` environment variable to run on another port.
- **Fetch fresh** ignores the cache.
- There is nothing to install: no `npm install`, no `node_modules`.

### Try the demo (no Azure account needed)

The `demo/dummy-data` branch serves a fake subscription, "Contoso Retail (demo)", so you can see every feature without `az login` or any live data.

```powershell
git switch demo/dummy-data
$env:DEMO='1'; node server.js
```

1. Open <http://localhost:4173>. A **Demo data** badge shows in the header.
2. Pick **Contoso Retail (demo)**, select the three `rg-retail-*` groups, and press **Run audit**.
3. Press **Fetch fresh** once: the demo data moves one step (an open SSH rule fixed, a stray public IP added), so **Since last audit** shows Fixed, Better and New changes.

All demo data lives in `demo/fixture.js`: invented names, zero GUIDs and documentation-only IPs (203.0.113.x). Nothing is read from Azure. Restart the server to reset it.

### Azure permissions

Your `az login` identity needs read access to the subscription:

| What | Typical role |
|---|---|
| Resources, settings, locks, metrics, role assignments | Reader |
| Defender for Cloud findings | Reader or Security Reader |
| Cost of the last 30 days | Cost Management Reader (if Reader alone is refused) |

A part that cannot be read shows as **error** in its own cells. The rest of the audit still runs.

---

## Safety model

The tool is meant to be  read-only by construction, not by promise.

- **Only reads.** Azure Resource Graph and Cost Management are query APIs (POST, but nothing is written).
  Everything else is a GET.
- **No input reaches a query.** Every KQL query is a constant in `server.js`. Resource group names
  from the browser are first matched against the list Azure returned, then used only to filter rows
  or to build a GET path. The subscription id must be a GUID that appears in your own subscription list.
- **Paths come from Azure.** Every GET path is built from a resource id that Resource Graph returned,
  or from a resource group name already matched against Azure's list.
- **Next-page links are only followed back to `management.azure.com`**, so the token is never sent elsewhere.
- **Local only.** The server binds to `127.0.0.1`, rejects any other `Host` header (DNS rebinding),
  and answers only `GET`.
- **CSV is formula-safe.** Text cells starting with `= + - @` are prefixed with `'`, so a crafted Azure name
  cannot run as a spreadsheet formula.
- **No secrets on disk.** The token comes from `az account get-access-token` and lives in memory.
  Secret *values* are never read: the secrets checks look at names only.

---

## How it works

```mermaid
flowchart LR
  subgraph Browser["Browser: index.html"]
    UI[Tabs: Overview, Audit, Suspected, Compare, Network]
    LS[(localStorage: comments, risk acceptances, run history)]
    X[xlsx.js: Excel writer]
    R[risk.js: acceptance rules]
    H[history.js: change rules]
  end
  subgraph Server["Node server: server.js (127.0.0.1, GET only)"]
    C[checks.js + dbsettings.js: audit rules]
    T[topology.js: network map]
    S[suspects.js + usage.js: orphaned and idle]
    CACHE[(in-memory cache)]
  end
  AZ[(Azure: Resource Graph, ARM GETs, Monitor, Cost Management)]
  CLI[az CLI token]
  UI -- /api/... --> Server
  Server -- read only --> AZ
  CLI --> Server
  UI --- LS
```

### One audit run

1. **`/api/audit`**: the server runs a few Resource Graph queries for the whole subscription
   (resources with full settings, Defender findings, role assignments), plus one paged resource list
   per selected group to get **creation times**. Rules in `checks.js` turn the rows into one answer
   per question and resource group. `topology.js` builds the network map from the same rows.
2. The page shows that at once. Database and storage settings are not in Resource Graph, so those
   rows show **loading**.
3. **`/api/dbsettings`**: per database or storage account, a few GET calls (SQL auditing, encryption,
   diagnostic settings, Postgres parameters, metrics, blob soft delete) and the locks of each group,
   4 resources at a time. The loading rows are swapped for real answers.
4. **`/api/cost`** and then **`/api/usage`** fill in cost and idle-resource data, which is the slowest part.
5. When everything has arrived, the run is saved in the browser for the next comparison.

### Data sources

| Azure API | Used for | Module |
|---|---|---|
| Resource Graph (KQL) | Resources and their settings, Defender assessments, role assignments and definitions | `server.js` |
| ARM GET: resource list with `$expand=createdTime` | When each resource was created (risk acceptances) | `server.js` |
| ARM GET: SQL `auditingSettings`, `transparentDataEncryption` | Auditing and encryption | `dbsettings.js` |
| ARM GET: `diagnosticSettings` | Where logs are sent | `dbsettings.js` |
| ARM GET: Postgres `configurations/{name}` | pgaudit, TLS, Query Store | `dbsettings.js` |
| ARM GET: `blobServices/default` | Blob and container soft delete | `dbsettings.js` |
| ARM GET: `Microsoft.Authorization/locks` | Resource group locks | `dbsettings.js` |
| Azure Monitor metrics (30 days) | Database sizing, storage and resource usage | `dbsettings.js`, `usage.js` |
| Cost Management query (30 days) | Cost per group and per resource | `server.js` |

### Caching

| Data | Kept for |
|---|---|
| Resource Graph data, creation times | 5 minutes |
| Database settings, cost, usage | 1 hour |
| Role names | 1 hour |
| Token | until 5 minutes before it expires |

Concurrent requests share one fetch. Throttled (429) responses are retried after the wait Azure asks for.

---

## Tech stack and why

| Choice | Why |
|---|---|
| **Node.js, no dependencies** | Nothing to install, no supply chain to audit, runs anywhere Node runs. The built-in `fetch`, `http` and `node:test` cover everything. |
| **Plain HTML, CSS and JavaScript, no framework** | One page, a few tabs, no build step. Easy to read and change. |
| **`az login` for auth** | No app registration, no client secret, no consent flow per tenant. It uses the access you already have, and only on your machine. |
| **Azure Resource Graph** | One query returns every resource of a type across the subscription with full settings, in about a second. Far faster than listing resources one by one. |
| **Plain ARM GETs for what Resource Graph lacks** | Auditing, encryption, Postgres parameters, metrics, locks and soft delete are not indexed by Resource Graph. |
| **Rules as pure functions** (`checks.js`, `dbsettings.js`, `risk.js`, `history.js`, `topology.js`) | They take rows and return answers, with no network. That makes them testable on fake data and safe to share. |
| **Hand-built `.xlsx` writer** (`xlsx.js`) | Excel files are zipped XML. Writing the few parts needed (styles, merges, links, freeze, filter) avoids a large library. |
| **Hand-drawn SVG network map** | A fixed grid with lanes and right-angled lines reads cleanly and exports as one file, with no graph library. |
| **Browser `localStorage` for notes and history** | Per person, no server-side storage, nothing to back up or secure on a shared disk. |

---

## Features

### Header

- **Subscription** picker.
- **Resource group** dropdown: search, select all or clear. Groups are listed under "Selected",
  "Look like environments", "Other", and a folded "Created by Azure" section.
- **Run audit** and **Fetch fresh**. The time of the Azure data is shown on the right.
- Each selected group becomes a column. Names containing dev, stg or prod are shortened to that word.

### Overview tab

- **Security band:** the number of High-severity fails, then Medium, Low, unrated and "need review",
  with a meter. A Defender finding that repeats a sheet check is counted once. Risk-accepted fails are not counted.
- **Cost band:** spend of the selected groups in the last 30 days, idle resources still billing,
  and suspected orphans.
- **Since last audit:** how many findings are Fixed, Better, New and Worse compared with the previous
  run, with a list. Click a row to open it in Audit.
- **Fix first:** the top 10 findings by severity, then the number of groups affected.
- **Failed checks per resource group** (with a trend line over past runs) and **per category**.
- **Cost per resource group** and the **costliest resources**.

### Audit tab

- One row per question and one column per resource group, grouped by the workbook's blocks.
- Status per cell: **fail, review, risk accepted, pass, info, n/a, error, loading**.
- Severity badge per question: High, Medium or Low.
- Click a cell to see the resources behind the answer, each with an Azure portal link.
  Flagged resources show in red.
- **Search** with synonyms: "database" also finds SQL and Postgres rows, "vault" finds Key Vault.
  It searches questions, answers, resource names and comments. Press `/` to focus it and Esc to clear it.
- **Status tiles** filter the list.
- **Comments:** a speech-bubble icon on each question. Hover to read, click to write.
  Comments go into the Excel and CSV downloads.
- **Risk acceptance:** under a flagged resource in a failing cell, "Accept risk" asks for a reason.
  See [Risk acceptance](#risk-acceptance).
- **Change tags** (fixed, better, new, worse) show what moved since the last run.
- **Download** menu: Excel or CSV.

### Suspected tab

Resources that look orphaned or idle, across the whole subscription:

- **Structural** (`suspects.js`): things with nothing attached or switched off, such as unattached disks,
  old snapshots, empty App Service plans, stopped VMs, and unused network resources.
- **Usage** (`usage.js`): resources that cost money but show no or little activity in Azure Monitor
  over 30 days. Only resources above a small cost threshold are checked, costliest first.
- Each one says whether it still bills. "Idle" is evidence, not a verdict: ask the owner first.

### Compare tab

Every resource of the selected groups, by type, side by side, to spot what one environment has
and another lacks.

### Network tab

One map per resource group, read left to right:

- **Internet:** public IPs.
- **VNets and subnets:** each subnet shows its address range and its NSG. A missing NSG is flagged.
  Inside each subnet are three lanes: what the internet reaches on the left, private endpoints on the
  right, and everything else in the middle.
- **PaaS outside VNets:** storage, SQL, Postgres, Key Vault, container registries, AI accounts and
  Container Apps environments, each placed level with its private endpoint. Those with none are grouped
  under "No private endpoint".
- **Colours:** red is reachable from the internet, amber is public but limited, grey is private.
  The rules are the same as the audit checks (`vm-ports`, `db-public`, `storage-network`, `kv-firewall`,
  `acr-network`, `ca-backend-private`), so a red box is always a failing check.
- **Lines:** a public IP to what it reaches, and a private endpoint (dashed) to its target. Lines are
  straight when both ends share a row and right-angled otherwise, each in its own channel.
- **Hover** a box to highlight its connections. **Click** it for the reason and a portal link.
- **Download SVG** saves the svg diagram.

### Risk acceptance

A failing finding can be accepted for one specific resource, with a required reason.

- The cell turns **yellow** with a "risk accepted" marker. It is never green and never counted as a pass.
- If only some flagged resources are accepted, the cell stays red and says "1 of 3 risk accepted".
- Acceptance is per check and per resource. The same resource failing another check is not accepted.
- **A resource that was deleted and created again is not covered by the old acceptance.**
  Azure ids are paths, so a new resource with the same name gets the same id. The app compares the
  resource's creation time with the acceptance date. If the resource is newer, the cell turns red again.
- If creation times cannot be read, acceptances are paused, so the cell stays red rather than wrongly yellow.
- Rules: `risk.js`. Tests: `test/risk.test.js`.

### Since last audit

- Each complete run is saved in the browser, up to 20 per subscription.
- Each resource group is compared with its own previous run:
  - **New:** it was not failing and now fails.
  - **Fixed:** it was failing and now passes, or is n/a.
  - **Better:** still failing with fewer flagged resources, or now only needs review.
  - **Worse:** still failing, with a resource flagged that was not before.
- The comparison uses Azure's own status, before risk acceptances: accepting a risk is not fixing it.
- Error and loading cells never count as changes. A question added since the last run is not a new finding.
- Runs within the 5-minute cache share one snapshot. Use **Fetch fresh** to record a new one.
- Rules: `history.js`. Tests: `test/history.test.js`.

---

## The checks

61 checks answer the workbook's questions. Defender for Cloud adds one row per unhealthy
recommendation on top of these.

| Block | Checks | Examples |
|---|---|---|
| Security / Networks / Connectivity | 18 | VNet peering state and cross-subscription peerings, unused subnets, default outbound access, NSG rules open to any source, NSG scope, duplicate NSGs, flow logs, private endpoint approval and placement, unused NAT gateways and public IPs, naming |
| Security / Databases | 6 | Private path, public access, Entra authentication, SQL and Postgres auditing, encryption at rest and in transit, Postgres HA and geo-backups |
| Security / Storage Accounts | 4 | Shared key access, private endpoints, network restriction, unused accounts |
| Security / Network Exposure & Segmentation | 5 | Key Vault firewall, container registry network access and admin user, anonymous blob access, AKS API server access |
| Security / Data Protection & Encryption | 3 | Minimum TLS 1.2 on storage and SQL, HTTPS-only web and function apps |
| Security / Data protection (deletion) | 3 | Resource group locks, blob and container soft delete, Key Vault purge protection |
| Security / Compute | 8 | Backend apps private, TLS between apps, managed identity roles, Container Apps zone redundancy, jump servers, open ports, who has access, unused role assignments |
| Security / Identity, AuthN and AuthZ, Permissions | 6 | Passwordless managed identities, secrets in environment variables (names only), where database credentials live, Key Vault RBAC, AI key access, least privilege |
| Security / Edge / Front Door | 2 | Managed WAF in Prevention mode, DDoS protection |
| Optimizations | 6 | Container app sizing, SQL and Postgres sizing from 30-day metrics, Postgres Query Store |

### Status

| Status | Meaning |
|---|---|
| fail | The rule is broken. The resources that break it are flagged. |
| review | Facts are listed and a person must judge, for example "is this peering required?" |
| risk accepted | Every flagged resource has an accepted risk with a reason. |
| pass | The rule holds. |
| info | Facts only, nothing to judge. |
| n/a | No such resource in this group. |
| error | Azure could not be read for this cell. It is never shown as a pass. |

### Severity

Severity is a judgment call kept in one place (`CHECK_SEVERITY` in `checks.js`):

- **High:** data or a machine is reachable or readable by someone who should not get there.
- **Medium:** a safety net is missing (identity, logging, policy, resilience), but nothing is directly exploitable.
- **Low:** clutter or hygiene.
- Checks that only report facts have no severity. Defender rows keep Defender's own rating.

### Prod-only questions

Some questions only matter in production: zone redundancy, Postgres HA, locks, soft delete and
purge protection. They are never a fail. A missing safeguard is shown as **review** in every group,
and the person auditing decides per environment.

---

## Exports

### Excel (`.xlsx`)

Formatted like the audit workbook:

- A title banner, a "Resource groups" band and a dark header row.
- Parameter (rotated), Category and Resources merged over their blocks. A thin line closes each
  resource block and a thicker one each category.
- One column per resource group. Each answer is coloured by status (red fail, yellow review or
  accepted, green pass), followed by one row per flagged resource as a clickable portal link
  (up to 25, then "+N more").
- A **Comments** column.
- Frozen header and question columns, an autofilter, and landscape fit-to-width for printing.
- No em dashes in any text.

### CSV

Plain data, one row per resource per group, for filtering and scripts. Columns: parameter, category,
resource, question, group, severity, status, answer, resource, flagged, detail, portal link,
risk-accepted reason, comment.

### Network map (SVG)

From the Network tab, for reports and slides.

---

## What is stored where

| Where | What | Key |
|---|---|---|
| Server memory | Token and cached Azure data | expires (see Caching) |
| Browser localStorage | Last subscription and group selection | `audit.sel`, `audit.rgs.<sub>` |
| Browser localStorage | Comments per question | `audit.comments.<sub>` |
| Browser localStorage | Risk acceptances per resource | `audit.risks.<sub>` |
| Browser localStorage | Snapshots of past runs | `audit.history.<sub>` |

Nothing is written to disk by the server. Browser data is per person and per browser.
Clearing site data removes it.

Snapshots, comments and acceptances contain client resource names. Treat exported files and
browser profiles as client data.

---

## Project layout

| File | Role |
|---|---|
| `server.js` | HTTP server, Azure calls, caching, routes |
| `checks.js` | Rules for questions answered from Resource Graph, severities, shared exposure helpers |
| `dbsettings.js` | Rules for questions that need per-resource GETs or metrics |
| `topology.js` | Network map data per resource group |
| `suspects.js` | Rules for structurally orphaned resources |
| `usage.js` | Rules for idle resources from metrics |
| `risk.js` | Risk acceptance rules (runs in the browser and in tests) |
| `history.js` | "Since last audit" rules (runs in the browser and in tests) |
| `xlsx.js` | Minimal `.xlsx` writer (runs in the browser) |
| `index.html` | The whole page: layout, styles and UI code |
| `test/` | Tests on fake data |

### Routes

| Route | Returns |
|---|---|
| `GET /` | The page |
| `GET /xlsx.js`, `/risk.js`, `/history.js` | Browser scripts (fixed names, no path from the URL reaches the disk) |
| `GET /api/subscriptions` | Subscriptions you can see |
| `GET /api/rgs?sub=` | Resource groups with resource counts |
| `GET /api/audit?sub=&rgs=` or `&all=1` | Checks, Defender rows, suspects, resources, network map, creation times |
| `GET /api/dbsettings?sub=&rgs=` | Database, storage, lock and deletion-protection checks |
| `GET /api/cost?sub=` | Cost per group and resource, last 30 days |
| `GET /api/usage?sub=` | Idle and low-use resources |

Add `&refresh=1` to any route to skip the cache.

---

## Tests

```powershell
node --test
```

83 tests, all on fake data: no Azure, no token, no client names.

| File | Covers |
|---|---|
| `test/checks.test.js` | A failing and a passing case for every High-severity check, plus the prod-only, TLS, lock, soft delete and sizing rules. Guards: every check survives an empty group, every check id is unique (comments and acceptances are filed by id), and every High check has a test. |
| `test/risk.test.js` | When an acceptance holds, a re-created resource, unreadable times, partial acceptance, per-check scope |
| `test/history.test.js` | Fixed, new, better and worse; acceptances are not fixes; errors are not changes; new questions are not new findings; history cap |
| `test/topology.test.js` | Red, amber and grey rules for VMs, PaaS and Container Apps; private endpoint links; subnets without an NSG |

---

## Adding a check

1. Add an entry to `CHECKS` in `checks.js` (or to `DB_CHECKS` in `dbsettings.js` if it needs a GET per resource):
   ```js
   {
     id: 'my-check',                    // unique and stable: comments and acceptances are filed under it
     parameter: 'Security', category: 'Networks / Connectivity', resource: 'VNet',
     question: 'Exact wording from the audit sheet?',
     run(c) {                           // c holds the rows of one resource group
       if (!c.vnets.length) return res('na', 'No VNets.');
       const items = c.vnets.map((v) => ({ name: v.name, id: v.id, bad: false /* your rule */, detail: '...' }));
       const bad = badCount(items);
       return bad ? res('fail', `${bad} of ${items.length} ...`, items) : res('pass', '...', items);
     },
   },
   ```
2. If it needs a new resource type, add the type to `TYPES` and to the per-group context in `runChecks`.
3. Give it a severity in `CHECK_SEVERITY`.
4. Add a failing and a passing test in `test/checks.test.js`. A High check without a test fails the suite.
5. Run `node --test`.

Rules of thumb used throughout:

- If a fact cannot be read, the answer is **error**, never pass.
- If a person must judge, the answer is **review**, never pass.
- If a value is unset and Azure treats unset as allowed, it counts as allowed.

---

## Limits and known gaps


- **SQL firewall rules are not read.** A SQL server with public access on shows as a fail and as red
  on the map, even if its firewall is narrow.
- **Secrets checks look at names only.** A secret under an innocent name is not caught.
- **Container apps are classed as backend or frontend by name** ("api" or "backend" means backend).
- **Front Door WAF has only been tested on fake data.**
- **The network map** has been tried on one VNet per group. Many-VNet hub-and-spoke layouts may need tuning.
- **Notes, acceptances and history live in one browser.** They are not shared between people or machines.
- Cost data is the last 30 days of actual spend, including resources deleted in that time. It is not a forecast.
