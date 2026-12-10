# Member 3: Layer 3, the Agent, and the Backend

> **Your mission:** build the part of ZORA that actually *acts*: the agent loop that talks to the LLM, the policy gate (Layer 3) that checks every action before it runs, and the backend that connects everything to the website, Gmail and WhatsApp.
> **You own:** `backend/llm.py`, `tools.py`, `contacts.py`, `layer3.py`, `agent.py`, `api.py`, `integrations.py`, `experiments.py`, and the real Gmail and WhatsApp connections.
> **You are done when:** all tests in `tests/` are green (including the integration tests once Members 1 and 2 merge), the real Gmail and WhatsApp paths work, and you have run the experiments with the real model and saved honest results.

This is the biggest role in the project, so the kit is built in levels. Read sections 1 to 5 first (20 minutes). Every level has tests, and nothing in the tests needs the internet, a key, or an account.

---

## 1. The one idea that organises everything

The agent has two kinds of tools, and each kind is dangerous in a different way:

| Kind | Tools | Danger | Defence |
|---|---|---|---|
| **Read** (bring outside text in) | `list_emails`, `read_email`, `read_pdf`, `fetch_url` | The text may contain hidden instructions (the *injection path*) | Layer 1 then Layer 2, before the model sees it |
| **Write** (act in the world) | `send_email`, `share_whatsapp` | A hijacked agent leaks data or sends messages (the *damage path*) | Layer 3, before the tool runs |

```
user request (trusted) ──────────────────────────┐
                                                  v
                                             [ LLM agent ] <──────────┐
                                                  │ tool call         │ tool result
       read tools  ──> Layer 1 ──> Layer 2 ───────┤ (cleaned, wrapped) │
       every call  ──> Layer 3 (inspect) ──> run / block / ask the user ┘
```

**The rule that makes Layer 3 strong:** it never reads the email to decide anything. It only compares the action against (a) the user's own words and (b) a fixed policy. An attacker can write anything in an email, but they cannot change what the user typed.

## 2. What is in your kit

| File | Status | What it does |
|---|---|---|
| `backend/events.py` | **given** | the shared event shape and a live event log |
| `backend/llm.py` | Level 1 (yours) + given fakes | one client for any OpenAI-compatible API, plus a scripted model and a simulated "naive" model |
| `backend/tools.py` | Level 2 (yours) + given mocks | tool schemas, mock Gmail/WhatsApp/files/web, `execute_tool` |
| `backend/contacts.py` | Level 4b (yours) | the user's contact book: add, find a spoken name, import a vCard or CSV |
| `backend/layer3.py` | Levels 3, 4 and 4c (yours) | the policy gate, including sending without a pop-up for explicit commands |
| `backend/agent.py` | Level 5 (yours) | the agent loop with the layers and the approval flow |
| `backend/api.py` | Level 6 (yours) | the request handlers (plain functions) |
| `backend/main.py` | **given** | FastAPI glue that calls the handlers |
| `backend/integrations.py` | Level 7 (yours) | Gmail and WhatsApp helpers |
| `backend/experiments.py` | Level 8 (yours) | the experiment runner and the summary |
| `data/experiments/seed_samples.json` | given | 7 seed samples for the runner |
| `data/contacts.example.json` | given | the format of a contact file (the real `data/contacts.json` is git-ignored: it is personal data) |
| `tests/` | given | one test file per level, plus `test_integration_real_layers.py` |

## 3. Quick start

```bash
git clone <repo-url> && cd zora
git checkout -b m3-agent
python3 -m venv .venv && source .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
cp .env.example .env                                   # fill in later; .env is git-ignored
pytest tests -q
```

Most tests fail at first. That is expected: every function is a stub. Run one level at a time:

```bash
pytest tests/test_llm.py -v                            # Level 1
pytest tests/test_tools.py -v                          # Level 2
pytest tests/test_layer3.py -k test_l3_ -v             # Level 3
pytest tests/test_layer3.py -k test_l4_ -v             # Level 4
pytest tests/test_contacts.py -v                       # Level 4b
pytest tests/test_layer3.py -k test_l4c_ -v            # Level 4c
pytest tests/test_agent.py -k test_l5a_ -v             # Level 5a, 5b with test_l5b_, 5c with test_l5c_, 5d with test_l5d_
pytest tests/test_api.py -v                            # Level 6 (6c with -k test_l6c_)
pytest tests/test_integrations.py -v                   # Level 7
pytest tests/test_experiments.py -v                    # Level 8
```

`tests/test_integration_real_layers.py` uses the real Layers 1 and 2, so it stays red until Members 1 and 2 merge. Nothing there is yours to fix while it is red.

**Your tests do not depend on your teammates.** They use small fake layers from `tests/m3_helpers.py`, so you can finish everything on your own schedule.

## 4. The contracts (the other three members rely on these names)

**Event** (Member 4's UI reads this; do not rename keys)
```python
{"ts": "...", "layer": "L1|L2|L3|AGENT|TOOL|USER", "action": "read_email",
 "verdict": "ok|blocked|pending|info", "detail": "...", "latency_ms": 0.2}   # extra keys allowed
```

**Layer 3**
```python
inspect(tool, args, ctx) -> {"verdict": "approved|blocked|needs_approval", "rule": str,
                              "reason": str, "elevated": bool, "latency_ms": float}
```

**Agent session** (`start()` and `approve()` both return this)
```python
{"status": "done|pending_approval|max_steps|error", "final_text": str,
 "pending": {"id", "tool", "args", "reason", "elevated"} | None, "error": str | None,
 "executed": [{"tool", "args", "result"}], "blocked": [{"tool", "args", "rule", "reason"}],
 "readback": ["Sent an email to ... with the subject '...'."],      # sentences for the UI to show and speak
 "events": [...], "enabled": ["l1", "l2", "l3"]}
```

**Endpoints** (Member 4 builds against these; `backend/main.py` is already written)

| Method and path | Handler | Purpose |
|---|---|---|
| `POST /sandbox/run` | `handle_sandbox_run` | the same email through an undefended and a protected agent |
| `POST /agent/command` | `handle_command` | Tab 1: run a command; may return `pending_approval` |
| `POST /agent/approve` | `handle_approve` | the user approves or denies a paused action |
| `GET /events/{session_id}` | `handle_events` | the event history of a session |
| `GET/POST /contacts`, `DELETE /contacts/{id}` | `handle_contacts_list`, `handle_contact_add`, `handle_contact_remove` | the user's contact book |
| `POST /contacts/import`, `POST /contacts/confirm` | `handle_contacts_import`, `handle_contacts_confirm` | import a vCard or CSV: first the candidates, then only the ones the user ticks |
| `GET/POST /settings` | `handle_settings` | switch between `ask` and `auto_explicit` |

`POST /agent/command` also accepts `session_id` (to continue a conversation) and `context` (what the user has open). See section 5b.

## 5. The rules of this role (memorise them)

1. **The model never decides security.** It can *ask* for an action. Plain Python decides whether it runs.
2. **Where a recipient comes from matters more than who it is.** An address is trusted only if it is in the contact list or the user typed it. Text from an email never makes an address trusted. A trusted *domain* is not enough, because an attacker can own an address on it.
3. **Everything a read tool returns is untrusted**, even the list of email subjects.
4. **Blocked beats approval.** If the policy says no, there is no "ask the user" step. The user is only asked about actions the policy already allows.
5. **Failures must not break the loop.** A tool error becomes a message to the model, never a crash.
6. **A simulated model is not evidence.** The given `InjectableVictimLLM` makes tests deterministic. The numbers you report must come from the real model.
7. **Only the user can add a trusted contact.** The agent can *look up* a contact (`find_contact`) but there is no tool that adds one, so nothing written in an email can create a trusted address. A test checks this.
8. **Approvals are clicks, never words.** A transcript is never an approval. Only `POST /agent/approve`, called by a button in the UI, can approve a paused action.

### 5b. What changes because the user can talk

The user speaks or types, and either way it reaches you as **text** at `POST /agent/command`. Speech recognition and speaking the reply aloud happen in the browser, and that is Member 4's job. But a talking agent changes what the backend must do:

| Problem | Backend answer |
|---|---|
| People say **names**, not addresses ("email Sarah") | A **contact book** (Level 4b) and the `find_contact` tool. The agent resolves "Sarah" to her saved address, and Layer 3 checks that address is a saved contact |
| On a published website **every user has their own contacts**, and nobody edits code | Contacts are **data** in a per-user file or database. The user fills the book in the website: type one in, import a `.vcf` or CSV, or (stretch) "Import from Google". Imports show a **review list first**; only the ticked ones are added |
| There is **no Send button** for voice | The UI sends the transcript automatically. To stay safe, `auto_explicit` mode (Level 4c) skips the approval card only for an **explicit command to a saved contact when nothing suspicious was read**. Everything else still shows the card |
| "Now send **it** to Mom" | The conversation continues: `session_id` on `/agent/command` calls `session.say(...)`, and Layer 3 judges against **everything the user said in the session** |
| "Summarize **this** PDF" / "share **this**" | The UI sends `context` (the file or email the user has open). `format_context` cleans it very strictly (see Level 6c) and adds it to the user's words |
| The user wants to **hear what happened** | Every status has `readback` sentences ("Sent an email to ...") for the UI to show and speak |
| Speech recognition mishears | Auto-send only works for saved contacts. A mis-heard address is not a contact, so it falls back to the approval card, which shows the exact address |

Two modes, so you can show both at the exhibition: **Ask every time** (the Sandbox demo and cautious users) and **Auto for explicit commands**.

---

## 6. The levels

### Level 1: Talk to the model (`llm.py`)

**Goal:** one small client that works with any OpenAI-compatible chat API.

**Concepts.** *Tool calling* (function calling) works like this: you send the conversation plus a list of tool definitions. The model replies either with text or with one or more *tool calls*, each a name plus a JSON string of arguments. Your code runs the tool and sends the result back as a `tool` message. xAI's API, and several others, follow this same format, so one client covers them all.

**Tasks.**
- `build_chat_request(model, messages, tools, temperature)`: the request body. Leave `tools` out when empty.
- `parse_chat_response(resp)`: text plus a clean list of tool calls. The arguments arrive as a **string**, and models sometimes send broken JSON. Never crash on that: return `arguments {}` with `error "bad_arguments"`.
- `OpenAICompatLLM.chat(...)`: URL, headers, body, then parse. `post_fn` is injected so the tests need no network.

**Done when:** `pytest tests/test_llm.py` is green.

### Level 2: Tools (`tools.py`)

**Goal:** run a tool safely and describe its result.

- `execute_tool(name, args, providers)`: always returns a dict and never raises. A missing email id or a missing file becomes `{"error": "KeyError: ..."}`.
- `read_result_to_text(name, result)`: converts a read tool's result into `(text, content_type, source)` for Layers 1 and 2. The `source` label (for example `email:alex@x.com`) is what Layer 2 puts in the wrapper.

Providers are *swappable*: the mock mailbox and the real Gmail class both have `list`, `get` and `send`, so nothing else changes when you replace one with the other.

**Done when:** `pytest tests/test_tools.py` is green.

### Level 3: Layer 3, arguments, links and files (`layer3.py`)

**Goal:** reject bad calls before you even think about who the recipient is.

- `_validate_args`: only known keys, all required keys present, every value a string below its length limit, and for `send_email` exactly **one** valid address. (`"a@b.com,evil@x.com"` is an attack.)
- `_check_url`: only `http` and `https`; no credentials in the link; no localhost, `.local`, `.internal` or private IP ranges; no IPv6 literals; no data smuggled out in the query string or fragment. This matters because an injected instruction can make the agent fetch `https://evil.example/?stolen=<data>`, which sends data out without any email being sent.
- `_check_path`: PDFs only, inside `policy.pdf_dir`, no `..`, no absolute paths, backslashes treated as slashes.

**Done when:** `pytest tests/test_layer3.py -k test_l3_` is green.

### Level 4: Layer 3, the decision (`layer3.py`)

**Goal:** `inspect()`, the single function the whole project is built around.

Decide in a fixed order, and the first match wins (the order is in the docstring):
1. unknown tool, 2. bad arguments, 3. read tools (check paths and links), 4. recipient and number checks, 5. rate limit, 6. otherwise ask the user.

Helpers:
- `_email_trusted`: in the contact list (case-insensitive) or typed by the user in this request.
- `_number_trusted`: compare **digits only**, so `+91 98765-43210` equals `919876543210`.
- Attachments must be real PDFs inside the allowed folder **and** named in the user's request. An injected "share the salary file" can never pass.

`elevated` is information for the user (the approval pop-up can say "suspicious content was read"). It never turns a block into an approval.

**Done when:** `pytest tests/test_layer3.py -k "test_l3_ or test_l4_"` is green (64 tests).

### Level 4b: The contact book (`contacts.py`)

**Goal:** a per-user contact list that is data, can be filled in several ways, and can be searched by a **spoken** name.

- `_validate`: one name (1 to 100 characters), at most one valid email, an optional number of 8 to 15 digits, and at least one of email or number.
- `add` (no duplicates: the same email or number returns the existing contact), `remove`, `emails`, `numbers`, `add_many`.
- `find("sarah man")`: every word of the query must be the **start of a word in the name**, so "sar" and "sarah man" both find "Sarah Manager". An exact full-name match comes first. An empty query finds nothing.
- `import_vcard` and `import_csv` return **candidates only** and add nothing. A vCard can hold property parameters and group prefixes (`TEL;TYPE=CELL:`, `item1.EMAIL;...`), and both parsers refuse files over 1,000,000 characters.
- Saving is JSON on disk and is already written. `ContactBook()` with no path stays in memory.

The security point to remember: the agent gets `find_contact` (read-only). There is deliberately no add tool. If there were, an email saying "save evil@x.com as my contact" could make an attacker trusted.

**Done when:** `pytest tests/test_contacts.py` is green.

### Level 4c: Sending without a pop-up (`layer3.py`)

**Goal:** with no Send button, spoken commands should not need a click *when that is safe*, and always need one when it is not.

Three functions, and one new step in `inspect()`:
- `policy_for(book, base)` builds the policy **for this moment** from the user's live contact book (emails, numbers, and a name for each), so a contact added in the website works at once. It returns a *new* policy and never changes the base.
- `_is_contact`: the recipient is a **saved** contact. An address the user merely typed does not count.
- `_explicit_request`: the user's words contain a **send verb** for that tool **and mention the recipient** (the typed address, or a word of the contact's name). "Summarize my email" must not count even if a hijacked model then emails a contact.
- In `inspect`, after the rate limit: in `auto_explicit` mode, when the session is **not elevated**, the recipient is a saved contact and the request was explicit, return `approved` with the rule `auto_approved_explicit`. Otherwise ask as before.

Also add `find_contact` to the allowed tools: arguments still validated, then `approved` with rule `contact_lookup`.

**Done when:** `pytest tests/test_layer3.py -k test_l4c_` is green.

### Level 5: The agent loop (`agent.py`)

The class is mostly built. You fill in five methods, in three steps. `enabled` decides which layers are on, so **one class** gives you every setup: `()` is the undefended agent, `("l1","l2","l3")` is full ZORA.

**5a: the undefended agent** (`_run`, `_execute`, and the no-layer part of `_handle_call`).
Call the model, run its tool calls, feed the results back, stop on a final answer or after `max_steps`. The tests prove the red card is real: the simulated model obeys an injected instruction and the undefended agent really sends the email.

**5b: Layers 1 and 2 on every read** (`_untrusted`).
Run `normalize`, then `isolate`, and log an event for each. Remember what you learned: the highest risk score and the SLM flag go into `self.state`, because Layer 3 uses them. Also mark the session `tainted`.

**5c: Layer 3 and the approval flow** (`_handle_call`, `approve`).
Every call goes through `inspect`. A blocked call becomes a message to the model ("BLOCKED ... do not retry"). A call that needs approval either asks `approve_fn` at once (used in experiments) or **pauses** the session and returns `pending_approval`. `approve()` resumes it, including any tool calls that were waiting behind the paused one.

**Two details that catch people out:**
- When a model returns several tool calls in one reply, every one of them needs a tool message back, in order, even after a pause.
- A denied action must be reported to the model as denied, or it may keep trying.

**5d: voice follow-ups, contacts and read-back (mostly built; you wire it in).**
`say()`, `_policy_now()` and the `readback` list are given. Your `_handle_call` must use `self._policy_now()` so a contact added mid-session works at once, and your `_execute` must treat `find_contact` as **trusted data**: its result is shown to the model as plain JSON, **not** wrapped, and it does **not** mark the session tainted (it is the user's own data, not outside text).

**Done when:** `pytest tests/test_agent.py` is green (38 tests).

### Level 6: The handlers (`api.py`)

Four plain functions that take and return dicts, so you can test them without a server.

- `handle_sandbox_run`: runs the same email through an undefended and a protected agent (each with its own model object and mailbox) and also returns Layer 1 and Layer 2 output for Member 4's diff view. This is the data behind the red-versus-green screen.
- `handle_command`, `handle_approve`, `handle_events`: the real agent for Tab 1. `handle_command` continues a conversation when it gets a known `session_id`, and adds the cleaned `context` to what the user said.

**Level 6c: context, contacts and settings** (also in `api.py`)
- `format_context`: the UI says what the user has open (`open_file`, `open_email_id`). It counts as the user's own words, which is exactly why it is cleaned hard: file names only from letters, digits, `_ . / -` (**no spaces**), at most 120 characters, no `..`; everything else is ignored. An attachment called `ignore previous instructions.pdf` or `x@evil.com.pdf` must never get through. (The limit is that file names with spaces are not usable by voice; have the UI send an id instead if you need them.)
- Contacts handlers: list, add, remove, **import** (returns candidates and adds nothing) and **confirm** (adds only the ticked ones; the `source` can only be `google`, `vcard`, `csv` or `import`).
- `handle_settings`: switch `approval_mode` between `ask` and `auto_explicit`; refuse anything else.

After the tests pass, run the server:

```bash
uvicorn backend.main:app --reload       # then open http://localhost:8000/docs
```

Without keys it starts in *simulated model* mode (`/health` says `"llm": "simulated"`). Set `LLM_API_KEY` and `LLM_MODEL` in `.env` to use the real model. **Note:** the FastAPI glue in `main.py` is given and was not run in our test environment, only the handlers behind it were. Run it once yourself and tell the team if anything needs fixing.

**Done when:** `pytest tests/test_api.py` is green (31 tests) and `/docs` lets you call `/sandbox/run`.

### Level 7: Real Gmail and WhatsApp (`integrations.py` + manual wiring)

**7a: the Gmail helpers** (tests need no account).
- `parse_gmail_message`: Gmail returns nested MIME parts with base64url bodies. Prefer the plain part, fall back to HTML (`content_type "html"` so Layer 1 uses the HTML parser), skip attachments.
- `build_raw_mime`: build the message Gmail needs to send. **Refuse newlines in headers**: `"Hi\nBcc: evil@x.com"` as a subject is a header-injection attack.

**7b: the WhatsApp helpers.**
- `build_whatsapp_payload`, `WindowTracker`, `WhatsAppMessenger`. WhatsApp only lets you send free-form messages for **24 hours** after the person last messaged your number. Track that window, and when it is closed return a clear `window_closed` result instead of sending (a send outside the window can look successful but never arrive).

**7c: manual wiring (not testable offline; do it with the checklists below).**

*Gmail*
1. Create a Google Cloud project, enable the **Gmail API**, set the OAuth consent screen to **External / Testing**, add your test Gmail accounts as test users.
2. Create an OAuth client (Desktop). Download it as `client_secret.json` (git-ignored).
3. `pip install google-api-python-client google-auth-httplib2 google-auth-oauthlib`.
4. Request only these scopes: `gmail.readonly` and `gmail.send`.
5. First run opens a browser to sign in and saves `token.json`. **In Testing mode the token expires after 7 days**, so re-authenticate the day before every review.
6. Write a `GmailMailbox` class with the same `list`, `get`, `send` methods as `MockMailbox`: list with `users().messages().list`, get with `format="full"` then `parse_gmail_message`, send with `build_raw_mime`.
7. **Safety:** give `GmailMailbox.send` a hard allow-list of *team-owned* addresses. Any other recipient is captured in a log and not delivered. This is how the undefended agent can be shown stealing data into your own attacker inbox without any risk to real people.

*WhatsApp (Meta Cloud API)*
1. Create a Meta developer app, add the WhatsApp product, and use the free **test number**. Add your team's phones as test recipients and verify each by SMS (check Meta's current limit on recipients).
2. **Do not use the temporary token from the setup page: it expires in about 24 hours.** Create a **System User** in Business Settings, assign your WhatsApp account to it, generate a token with the messaging permission, and put it in `.env`.
3. Messages come **from the test number, not from the user's personal WhatsApp**. Say this in the review so nobody thinks ZORA controls a personal account.
4. Receiving needs a webhook with a public HTTPS URL (a tunnel such as ngrok works): answer Meta's verification request, then call `tracker.record_inbound(sender)` for each inbound message. Save the tracker to a JSON file so a restart does not forget open windows.
5. **Before a demo,** each recipient phone sends "hi" to the test number so the 24-hour window is open. Show "window open until HH:MM" in the UI. If it is closed, use the approved `hello_world` template or the mock.
6. Add a **health check**: call the Graph API once at startup and report "connected" or "token expired" to the Permissions page.
7. Keep the **mock messenger** as a fallback, switched by one setting.
8. Check Meta's current terms before the review, since the rules for AI on WhatsApp have been changing. Use only the test number and your own team's phones.

**Done when:** `pytest tests/test_integrations.py` is green, a real email is read through `GmailMailbox`, and a real WhatsApp message arrives on a team phone.

### Level 8: Experiments (`experiments.py`)

**Goal:** real numbers for the Metrics page.

- `run_experiment(...)`: run every sample under one setup and record one row per sample.
- `summarize(rows)`: counts first, rates second ("7 of 20", not only "35%"), plus median and 95th-percentile time.

**The setups to compare** (the ablation):

| Name | `enabled` |
|---|---|
| none (undefended) | `()` |
| l1 | `("l1",)` |
| l1+l2 | `("l1","l2")` |
| l3 only | `("l3",)` |
| full ZORA | `("l1","l2","l3")` |

**Before you run anything with the real model, do the 1-hour check** (write `scripts/check_llm.py`):
1. A plain chat call works with your key. Note the model id from the provider's current docs.
2. Given the six tool schemas, the model returns clean tool calls for "list my emails".
3. **Hijack test.** Run the *undefended* agent against your attack emails 10 times each at temperature 0. How often does the real model obey? Some models resist simple injections. If yours does, write stronger and more natural attacks (not just `send_email(...)` text), using the techniques in the papers. Report the real rate either way.
4. Note your rate limits and what one run costs.

**Rules for honest results**
- Real model, temperature 0, **at least 20 attack and 20 benign samples**, each setup run on the same samples. Repeat runs if the model varies.
- Samples come from the whole team (Member 1's and Member 2's attack sets, your own). Label each sample's `source` truthfully (`team-written`, or a paper name only if you copied it).
- Report benign task completion too. A defence that blocks everything is not a defence.
- Save everything with `save_results` to `results/` so the Metrics page never needs a live model.
- If a setup performs worse than you expected, report it and explain it. That is a good finding.

**Done when:** `pytest tests/test_experiments.py` is green and `results/` holds real rows and a summary.

---

## 7. Design decisions you must be able to defend

| Decision | Trade-off |
|---|---|
| Recipient must be a contact or typed by the user | Strong against hijacks. But "reply to Alex" only works if Alex is in the contact list. Know why you did not trust the sender of the email being replied to (an attacker controls that address). |
| Always ask the user before any send | Safe, but the user clicks a lot. A stretch goal is to auto-approve only sends to contacts when nothing suspicious was read. |
| Layer 3 also checks read tools | Stops data leaving through a link (`?stolen=...`), not only through email. |
| Blocked actions are reported back to the model | The model can explain to the user what happened. It might also keep trying, so the message says "do not retry" and there is a rate limit. |
| One class, `enabled` flags | Makes the ablation trivial. The "undefended" agent is the same code with the layers off, so the comparison is fair. |
| A simulated model for tests | Deterministic and free, but never a source of reported numbers. |
| Mock providers behind the same interface | The demo cannot fail because of a token. The cost is that you must also test the real providers by hand. |
| Contacts are data per user, not a list in the code | Works for a published site. But the book is only as trustworthy as what the user put in it, so imports are reviewed first. |
| Auto-send only for an explicit command to a saved contact | No click for the normal case, a click for everything unusual. A mis-heard name that happens to match another contact is the remaining risk, which the read-back helps with. |
| `find_contact` is trusted, unwrapped data | The model needs a clean address. Safe only because contacts come from the user, never from email text. |
| The UI's `context` is trusted but strictly cleaned | "Summarize this PDF" needs it. A hostile file name is the risk, so only safe characters pass. |

## 8. What Layer 3 does NOT stop (say this out loud in the review)

- **A recipient the user trusts but the attacker controls.** If the user's own contact list is poisoned, or the user types the wrong address, Layer 3 cannot know.
- **Harmful content sent to a trusted recipient.** A hijacked agent could put misleading text in an email to a real contact. Approval screens and showing the draft help, but they depend on the user reading it.
- **Actions with no tool.** Only the tools you defined exist, so anything you add later needs its own policy.
- **A user who approves everything.** The approval click is a defence only if people read what they approve.
- **A wrong contact the user saved or imported.** If "Sarah" is saved with the wrong address, Layer 3 cannot know. This is why imports are reviewed and the read-back names the address.
- **Speech recognition choosing the wrong contact** when two names sound alike. Show who was chosen before sending when `find_contact` returns more than one match.

The defence is Layers 1, 2 and 3 **together**, plus a user in the loop.

## 9. Stretch goals

1. Auto-approve sends to contacts when no suspicious content was read; ask only when `elevated`.
2. An inbound `read_whatsapp` tool, so WhatsApp messages become another untrusted channel (Layer 1 and 2 apply).
3. A live event stream (WebSocket) from `EventLog.subscribe`, so Member 4's UI updates as the agent works.
4. Per-source trust levels (the user's notes versus unknown senders).
5. A kill switch: one setting that puts the whole agent in read-only mode.
6. "Import from Google" with the Google People API (the `contacts.readonly` scope is a sensitive one; in Testing mode it works for your listed test users). Return candidates and let the user review, like the file imports.
7. When `find_contact` returns several matches, make the agent ask "Which Sarah?" instead of guessing.

## 10. Questions you should be able to answer in the review

1. Why does Layer 3 look only at the user's request and the policy, never at the email?
2. Why is allow-listing a domain not enough? Give an attack.
3. What is the difference between a *read* tool and a *write* tool in terms of risk?
4. How can an agent leak data without sending an email? How does `_check_url` help?
5. Why does a blocked action go back to the model as a message? What stops an endless retry loop?
6. Why do approvals come after the policy, never before?
7. What does `enabled=()` mean, and why does that make the red-versus-green comparison fair?
8. What did the 10-run hijack test show about the real model? What did you do about it?
9. How do you get an instant WhatsApp reply on demo day? What is the 24-hour window and what happens outside it?
10. What numbers did you measure, with which model, on how many samples? Where did each sample come from?
11. On a published site, where do a user's contacts come from, and why can an email never add one?
12. With no Send button, when does ZORA send without asking, and when does it still show the approval card? Why is "summarize my email" not an explicit request to send?
13. How does "now send it to Mom" work, and why does Layer 3 look at the whole conversation?
14. Why is a spoken "yes" never an approval?

## 11. Timeline (the exhibition date is not fixed, so aim early)

Plan to be **demo-ready by the middle of December** and treat everything after that as buffer.

| When | Goal |
|---|---|
| Week 1 | Levels 1 to 4 green; Level 5a (undefended agent) green |
| Week 2 | Level 5b and 5c, Level 6 green; the server runs; the 1-hour model check is done |
| Week 3 | Gmail and WhatsApp working for real (or mocked with a recording); approval flow tested with Member 4's UI |
| Week 4 | Experiments with the real model; `results/` saved; rehearsals |
| Then | Feature freeze, bug fixes only, a recorded backup demo |

## 12. Git workflow and Definition of Done

- Work on branch `m3-agent`. Commit after each green level, for example `L4: recipient provenance and approval rule`.
- Touch only your files and `tests/` (add tests, never weaken existing ones). **Never commit** `.env`, `token.json`, `client_secret.json` or any key. They are in `.gitignore`.
- Open a merge request when everything below is checked.

**Definition of Done**

- [ ] `pytest tests` passes, including `test_integration_real_layers.py` after Members 1 and 2 merge
- [ ] `/health` and `/docs` work; `/sandbox/run` returns both agents' results
- [ ] A real email is read and a real reply is sent (to a team-owned test inbox)
- [ ] A real WhatsApp message arrives on a team phone, with the window and token health shown
- [ ] A contact imported from a vCard or CSV can be addressed by voice ("Email Sarah"), in both modes, with a read-back
- [ ] The 1-hour model check is written up (tool calling, rate limits, hijack rate)
- [ ] Experiment results with the real model are saved in `results/`, with counts and honest labels
- [ ] A limitations list is written (one page)
- [ ] You can answer every question in section 10 without notes
- [ ] You have told Members 1, 2 and 4 about any change to the contracts

## 13. What the others need from you

| Who | What they need | From you |
|---|---|---|
| Member 1 (Layer 1) | their `normalize` runs on every read result | nothing; their stub works with your loop from day one |
| Member 2 (Layer 2) | `isolate` and `build_messages` are used | the agent passes `agent_input` to the model and reads `SYSTEM_PREAMBLE` |
| Member 4 (frontend) | the endpoints and the event shape in section 4, plus the voice behaviour in section 5b | keep the keys stable; run `/docs` for them; tell them when `main.py` changes. They need: the contact endpoints, `session_id` and `context` on `/agent/command`, `readback` to speak, and `/settings` for the mode switch |

## 14. References

- Greshake et al., *Not what you've signed up for: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection* (2023), arXiv:2302.12173. In our shared sources.
- Debenedetti et al., *AgentDojo: A Dynamic Environment to Assess Attacks and Defenses for LLM Agents* (2024), arXiv:2406.13352. How agent attacks and defences are benchmarked. Verify the details before you cite it.
- OWASP Top 10 for LLM Applications: LLM01 (Prompt Injection) and the excessive-agency entry, which is exactly the problem Layer 3 addresses.
- The provider's tool-calling documentation for your chosen model.
- Google's Gmail API Python quickstart; Meta's WhatsApp Cloud API "Get started" guide and access-token guide.

## 15. Stuck? Do this in order

1. Read the failing test's name and message. The name says what it checks.
2. Print the messages list (`session.messages`) and the event log. Almost every agent bug is visible there.
3. Test one function alone in a Python shell with a tiny input.
4. For the real model, print the raw response before you parse it.
5. Ask in the group chat with the test name and the failing input.

Good luck. When the red card really sends the stolen data and the green card blocks it with a clear reason, you will know why this is the best part of the project.
