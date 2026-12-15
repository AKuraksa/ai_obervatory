# AI Observatory 2.0 · Windows x64

The standalone client is unsigned. Verify its SHA-256 against the handover manifest. Use an ordinary interactive account. Do not start it as a service. No Python, database server or compiler is needed.

1. Place the public trust.json exported from Debian beside ao-client.exe. Keep the separately verified SHA-256 from the Debian console available. Never copy server.keys, config.json, database files or a client profile to another computer.
2. Run ao-client.exe. Enter the 64 hexadecimal digits of the trust file digest when prompted. On first enrollment, paste the private one-use code from the administrator into the hidden console prompt. It expires in ten minutes.
3. Compare the entire station fingerprint in the console with the authenticated inventory. The administrator assigns a unique label and explicitly checks both the fingerprint and the Windows scope. Press Enter in the client to retrieve the signed grant. Subsequent starts reuse the same identity.
4. Type **4** and Enter to check registration and ingestion without counting activity. Type **1** for one local snapshot. **2** explicitly confirms a nonempty snapshot once. **3** discards it. **Q** exits. All commands require Enter. A new snapshot replaces the previous view. Nothing from a pending preview goes into the database or network.
5. The client reports confirmation only after checking a signed receipt. Keep it open for retries or restart under the same Windows account. The profile lives under LocalAppData in AI Observatory/Windows-v4. The private key and pinned trust are protected by user-scoped Windows DPAPI. The SQLite queue contains confirmed signed numeric summaries. Protect the whole profile with the user's account permissions.

## Detection limits

The collector inspects known fixed-drive installation locations, App Paths, current-user Store metadata and candidate process images only when requested. It opens no user documents, command lines or browser history. No paths, account names, process lists or preview details enter packets. A positive means an observed installation or running process, never proof of AI use.

Desktop verification uses local Windows Authenticode policy with cache-only retrieval and no online revocation check. Cursor requires the approved Anysphere signer, original Cursor.exe and a reviewed product alias including Grok Build. Ollama checks the signed ollama.exe and ollama app.exe variants. Multiple matches count once. Unusual locations and publisher changes can lead to missing or inconclusive results.

The MSIX check requires a known OpenAI family, Store origin, registered application identifier, declared executable and matching application evidence. A ChatGPT executable in a Codex package alone does not establish a product. Inaccessible metadata, conflicting names and ambiguous app entries remain inconclusive. The family list and version aliases require manual qualification on the actual lab machines. No real process inspection was run during development.
