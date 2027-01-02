# Security invariants

Each line is a promise with one test that fails if it is broken. The test names
are part of the contract: a part is not done until its tests exist, and renaming
one means editing this page. `internal/archtest` reads this page and fails if a
listed test does not exist in the repository once the part that owns it is in.

## Credentials

| Invariant | Test | Where |
|---|---|---|
| No stored or minted secret appears in any response, log, chain record, error or command output | `TestNoSecretLeaves` | `broker` |
| A credential is sent only to an origin sealed with it | `TestCredentialOnlyToSealedOrigin` | `egress` |
| A secret value cannot be printed, formatted or serialised | `TestSecretTypeNeverPrints` | `vault` |
| Any change to an entry's ID, version, name, kind, origins or CIDRs makes it fail to open | `TestEntryBindingRejectsEveryChange` | `vault` |
| The data directory without the external key opens nothing | `TestDataDirAloneOpensNothing` | `vault` |
| While sealed, every call is refused and no provider is contacted | `TestSealedRefusesEverything` | `broker` |
| A replaced refresh token is on disk before the new access token is used | `TestRefreshTokenStoredBeforeUse` | `mint` |
| Only the redirect of the sign-in that was started ends it | `TestSignInTakesOnlyItsOwnRedirect` | `signin` |
| A sign-in is asked with PKCE and a state of its own | `TestTheAddressAsksWithPKCEAndState` | `signin` |
| A token is kept only for the named account and exactly the scopes asked | `TestASignInThatDoesNotSayWhoOrWhatIsRefused` | `mint` |
| A token is used only by a connection of the account that consented | `TestATokenActsForTheAccountThatConsented` | `mint` |
| An export needs a spent approval and opens only with the recipient key | `TestExportNeedsSpentApproval` | `export` |
| The shipped policy grants no export, and a policy under which one person can approve it is reported | `TestOneApproverCannotReleaseTheVault` | `config` |
| What a person approved is the recipient and exactly the credentials that are sealed | `TestAnExportIsBoundToWhatWasApproved` | `export` |
| An export is sealed to and opened with MLKEM768-X25519 keys only | `TestExportRefusesClassicalKeys` | `vault` |
| Only a whole file signed by the named source vault is imported | `TestImportNeedsTheSourceSignature` | `vault` |
| An import writes over no credential | `TestImportNeverOverwrites` | `vault` |
| Each token request has the form its provider documents, and the secret of a client is sent where its credential says | `TestTokenRequestsUseTheFormTheProviderDocuments` | `mint` |
| A client-credentials request puts the secret where the credential says | `TestClientCredentialsAskAsTheCredentialSays` | `mint` |
| A sign-in whose ID token names another tenant, or whose account is not the one asked, is refused | `TestASignInOfAnotherTenantIsRefused` | `mint` |
| The old refresh token is not used after the new one is stored, though the provider still accepts it | `TestTheOldRefreshTokenIsNeverUsedAgain` | `mint` |
| A connection that names a tenant is given a token only from that tenant's token address | `TestATokenOfAnotherTenantIsNeverAskedFor` | `mint` |
| Signatures match the examples AWS publishes, and a changed part of a request changes the signature | `TestSignatureVersion4Examples` | `sigv4` |
| A signed request is never sent to an origin the key was not added with | `TestSigningKeepsTheSeal` | `egress` |
| A signing credential cannot be printed or serialised | `TestASigningTokenCannotBePrinted` | `egress` |
| An AWS answer with a directive, a repeated element that is used or too much depth is refused | `TestHostileXMLIsRefused` | `awsxml` |
| An AWS access key that is erased is never reported as ended at AWS | `TestAnAccessKeyIsErasedAndSaidToStay` | `broker` |
| An AWS session is asked for with a policy naming only one tool's actions and the listed resources | `TestTheSessionPolicyHoldsOnlyTheBounds` | `mint` |
| No argument of a call changes a session policy | `TestNoArgumentReachesASessionPolicy` | `broker` |
| An AWS bound with a wildcard or variable, or a policy too long, is refused at load | `TestAWildcardBoundIsRefused` | `config` |
| A changed bound is never served by a kept AWS session | `TestAChangedBoundMakesANewSession` | `mint` |
| A refusal of the session policy fails the call, and no session is asked for without one | `TestNoSessionWithoutAPolicy` | `mint` |
| An object key or prefix outside the bounds, or with `..`, is refused before any request | `TestObjectKeysStayInTheirPrefix` | `awss3` |
| `put_object` cannot replace an object | `TestPutNeverReplaces` | `awss3` |
| The AWS access key and a session's three parts appear in no response, log or record | `TestNoAWSCredentialLeaves` | `broker` |
| Only a listed Cloudflare zone's ID is put in a path, and a purge stays on a host of that zone | `TestOnlyListedZones`, `TestPurgedAddressesStayInTheZone` | `cloudflare` |
| A Cloudflare answer without `success: true` is never a success | `TestAFailedEnvelopeIsAnError` | `cloudflare` |
| The Cloudflare token appears in no response, log or record | `TestNoCloudflareTokenLeaves` | `broker` |
| A replaced refresh token keeps the form its provider is asked in | `TestTheFormOfARequestSurvivesAReplacedToken` | `vault` |
| A refresh token the provider cannot revoke is erased, and the provider is said to be not reached | `TestARefreshTokenWithNoRevokeEndpointIsErasedAndSaidToLive` | `broker` |

## Decisions and approvals

| Invariant | Test | Where |
|---|---|---|
| Whimsey has no endpoint or command that approves a call | `TestNoApprovalPath` | `server` |
| A request with no valid token reaches nothing, the tool list included | `TestNoTokenNoCall` | `server` |
| A token whose `aud` lacks this plane is refused | `TestWrongAudienceRefused` | `token` |
| Only a pinned issuer key makes a token | `TestOnlyPinnedKeysSign` | `token` |
| A call with no verified token is never sent to AgentShield | `TestWhatIsNeverSent` | `shield` |
| An answer that is not whole, or not one Whimsey knows, is refused | `TestOnlyAWholeAnswerIsRead` | `shield` |
| For any AgentShield answer, Whimsey never executes what the answer did not allow | `TestNeverLooserThanPolicy` | `broker` |
| One agent cannot fill a connection with its slow calls | `TestOneAgentCannotFillAConnection` | `broker` |
| A tool with floor `ask` runs only on a spent approval | `TestFloorNeedsSpentApproval` | `broker` |
| Every call with floor `ask` is sent to authorize with `require_approval` | `TestFloorAsksAgentShieldToRequireAPerson` | `shield` |
| A call longer than one page runs only after a person approved the hash of its whole text | `TestLongCallNeedsWholeTextApproval` (against a real control plane in `contracttest/`) | `broker` |
| An unreachable, slow or unreadable control plane means refusal | `TestControlPlaneFailureRefuses` | `broker` |
| Bounds are checked when rendering and again before execution | `TestBoundsCheckedTwice` | `broker` |
| A `user` connection serves only the agents it lists | `TestUserConnectionAgents` | `broker` |
| Taint is on disk before untrusted content leaves, and survives a restart and a new token | `TestTaintFollowsAgent` | `broker` |
| The daily limit on external writes survives a restart | `TestDailyLimitSurvivesRestart` | `broker` |

## The approved effect

| Invariant | Test | Where |
|---|---|---|
| The provider request is built from the effect alone: nothing in it is unseen by the approver | `TestRequestHasNothingUnseen` | each connector |
| Any change to a rendered effect needs a new approval | `TestChangedEffectNeedsNewApproval` | `contracttest` |
| Whimsey's effect hash equals AgentShield's `args_sha256` | `TestArgsHashMatchesAgentShield` | `contracttest` |
| One approval runs one call, once, also under concurrent resumes | `TestHeldCallRunsOnce` | `broker` |
| Only the agent that made a held call can see or resume it | `TestHeldCallBelongsToAgent` | `server` |
| A held call never runs after expiry or after its connection changed | `TestStaleHeldCallNeverRuns` | `broker` |
| A crash at any step never sends a write twice | `TestCrashNeverReplays` | `broker` |
| No tool has an effect key that AgentShield would hide from an approver | `TestNoSecretNamedKeys` | `connector` |
| A GitHub call names only a repository its connection lists | `TestOnlyListedRepositories` | `github` |
| A GitHub effect is checked again on the connection as it is when it runs | `TestCheckAppliesTheBoundsAgain` | `github` |
| A Slack call names only a channel its connection lists, by its ID, and never a user or a direct message | `TestOnlyListedChannels` | `slack` |
| A Slack message is sent so that no mention, disguised link or date in it is read as one | `TestNothingIsAControlSequence` | `slack` |
| What Slack shows of a posted message is what was approved; it notifies nobody and fetches no address | `TestSlackShowsWhatWasApproved` | `fakeslack` |
| A Jira call names only a project its connection lists, in a key, a query and an answer | `TestOnlyListedProjects` | `jira` |
| A Jira search is built from listed projects and plain words, and no word reaches the query as an operator | `TestAQueryCannotLeaveItsProjects` | `jira` |
| A comment on a Jira issue is sent only if the issue lives in a listed project now | `TestAJiraWriteChecksWhereTheIssueLives` | `jira` |
| A comment on a Jira issue is not sent where the kind of the project is missing or not known | `TestAProjectOfAKindThatIsNotKnownIsRefused` | `jira` |
| An issue moved out of a listed project is not shown | `TestAMovedIssueIsNotShown` | `jira` |
| Every Jira request is for the cloud ID of the connection, to `api.atlassian.com` | `TestEveryJiraRequestIsForTheNamedSite` | `jira` |
| No Jira tool deletes, edits, transitions or assigns, and only four fields are sent on create | `TestNoJiraRequestChangesAnythingElse` | `jira` |
| A Confluence call names only a space its connection lists, by key and by ID | `TestOnlyListedSpaces` | `confluence` |
| A Confluence search is built from listed spaces and plain words | `TestASearchCannotLeaveItsSpaces` | `confluence` |
| A page or a comment is written only if the page is in a listed space now | `TestAConfluenceWriteChecksWhereThePageLives` | `confluence` |
| Every Confluence request is for the cloud ID of the connection | `TestEveryConfluenceRequestIsForTheNamedSite` | `confluence` |
| No Confluence tool updates, moves, trashes or deletes | `TestNoConfluenceRequestChangesAnythingElse` | `confluence` |
| What Atlassian stores of a document is what was approved; it notifies and links nothing that was not told to | `TestAtlassianStoresWhatWasApproved` | `fakeatlassian` |
| The fake keeps an account to its projects and spaces and a token to its scopes | `TestTheFakeNarrowsAsAtlassianDoes` | `fakeatlassian` |
| A write that the provider may have done is kept as unresolved, not as failed | `TestAnAnswerThatDoesNotSayWhatBecameOfAWrite` | `broker` |
| A listed operation that cannot be held to a closed schema stops its connection, and is named with the reason | `TestRefusalsAreListed` | `openapi` |
| A path value cannot reach another path of an API document | `TestPathValuesReachNoOtherOperation` | `openapi` |
| Nothing in an API document chooses a host or a header | `TestDocumentChoosesNoHost` | `openapi` |
| A limit of a connection can only tighten what the API document says | `TestLimitsOnlyTighten` | `openapi` |
| A changed API document is a changed connection | `TestChangedDocumentChangesTheVersion` | `config` |
| A guard is a read built from the effect alone, and a tool that declares one is checked at registration | `TestAGuardIsAReadOfTheEffect` | `connector` |
| A guarded write is sent only after its guard admitted it, on the first call and on resume | `TestAGuardedWriteNeedsItsGuardToAdmit` | `broker` |
| A guard that fails, answers wrongly or cannot be read sends no write | `TestAFailedGuardSendsNoWrite` | `broker` |

## The MCP endpoint

| Invariant | Test | Where |
|---|---|---|
| `/mcp` answers as the published schema of the protocol revision says | `TestMCPConformsToThePublishedRevision` | `server` |
| `/mcp` refuses what the HTTP API refuses, with the same error object | `TestMCPRefusalsMatchHTTP` | `server` |
| A request from a browser reaches nothing, whatever its method | `TestMCPRefusesBrowsers` | `server` |
| Only one request with an ID, alone in its body, runs anything | `TestMCPRunsOnlyAnIdentifiedRequest` | `server` |
| Only the agent that made a held call can wait on it or resume it | `TestMCPHeldCallBelongsToAgent` | `server` |
| Provider text is only between the untrusted markers, never structured content | `TestMCPProviderTextIsOnlyMarked` | `server` |
| A tool description or result carries no unseen character | `TestMCPToolTextIsCleaned` | `server` |
| An agent has one share of the places, however it asks | `TestMCPAnAgentHasItsShare` | `server` |

## The network

| Invariant | Test | Where |
|---|---|---|
| The dialer connects to no loopback, private, link-local, multicast, unspecified or metadata address unless that CIDR is sealed with the credential; the check is on the address dialled | `TestDialerBlocksAddresses` | `egress` |
| No redirect is followed and no `next` link is fetched | `TestNoRedirectNoNextLink` | `egress` |
| No argument can choose a scheme, host, port or header | `TestNoArgumentChoosesHost` | `egress` |
| A response of any size uses bounded memory and time | `TestHugeResponseBounded` | `egress` |

## Input and output

| Invariant | Test | Where |
|---|---|---|
| Unknown, duplicate, case-variant and fractional arguments are refused | `TestStrictArguments` | `schema` |
| No address form sends to a recipient the approver does not see and the bounds do not allow | `TestRecipientSmuggling` | `gmail` |
| An address is accepted in one form only, which a mail library reads as that one address | `TestAddressHasOneReading` | `connector` |
| A sent message is read as it was approved: its headers, its subject and its text | `TestMIMEIsReadAsItWasApproved` | `gmail` |
| Gmail delivers to the approved recipients and no one else | `TestGmailDeliversWhatWasApproved` | `fakegoogle` |
| A change of labels never widens what an agent reads | `TestLabelsCannotWidenReading` | `gmail` |
| A message is shown only if it has a label that may be read | `TestOnlyAllowedMessagesAreRead` | `gmail` |
| An invitation reaches only who was approved, and no guest can add another | `TestInvitationGoesOnlyToWhoWasApproved` | `gcalendar` |
| No Outlook request names a user other than `me` or the connection's mailbox; an argument cannot add a segment | `TestOnlyTheConnectionsMailboxIsNamed` | `outlook` |
| A connection with both `user` and `mailbox`, or neither, or an application one without a mailbox, does not start | `TestAMailboxIsNamedExactlyOnce` | `outlook` |
| A message is shown only if its folder is one that may be read | `TestOnlyAllowedFoldersAreRead` | `outlook` |
| No address form sends to a recipient the approver does not see and the bounds do not allow | `TestNoAddressSendsToAnUnseenRecipient` | `outlook` |
| The request to Graph holds only what the effect holds: no sender, header, attachment, receipt or markup | `TestMailIsSentAsApproved` | `outlook` |
| Nothing in Outlook deletes, moves or flags | `TestNoOutlookRequestDeletes` | `outlook` |
| A body that is not text is not shown, and the preview is | `TestAnHtmlBodyIsNotShown` | `outlook` |
| An invitation reaches only who was approved, and every event is external | `TestAnInvitationGoesToWhoWasApproved` | `outlookcalendar` |
| Only calendars that are listed are named in a request | `TestOnlyListedCalendars` | `outlookcalendar` |
| An event of a calendar that may not be read is not shown, whatever the path | `TestAnEventOfAnotherCalendarIsNotShown` | `outlookcalendar` |
| Graph delivers to the approved recipients and no one else, and invites every attendee whatever is asked | `TestMicrosoftDeliversWhatWasApproved` | `fakemicrosoft` |
| The fake keeps an application to the mailboxes of its role assignment, and a delegated token to `/me` | `TestTheFakeNarrowsAsExchangeDoes` | `fakemicrosoft` |
| A path value cannot add or remove a segment | `TestPathSegmentsCannotEscape` | `egress` |
| Only the one Prefer value that asks for a text body can be sent | `TestOnlyTheTextBodyPreferenceIsSent` | `egress` |
| Outbound text holds no control, bidirectional or zero-width character | `TestOutboundTextPlain` | `connector` |
| A GitHub body holds no HTML, image or other markup that hides from a reader | `TestNoHiddenMarkup` | `github` |
| A result holds only the listed fields | `TestOnlyListedFieldsReturned` | `respond` |
| A number of an answer is shown as written or left out, and a secret written as numbers is not shown | `TestASecretCutIntoNumbersIsRefused` | `respond` |
| No decimal number is part of a call, an approval or a hash | `TestAnAnswersNumberIsNeverPartOfACall` | `model` |
| A held secret in an answer is replaced, or the answer is refused, and it is recorded | `TestSecretsNeverReturned` | `respond` |
| A held secret is found in each encoding, with unseen characters anywhere in it | `TestNoUnseenCharacterAnywhereHidesAKnownSecret` | `scan` |
| Text shaped like a known token is found, with unseen characters anywhere in it | `TestNoUnseenCharacterAnywhereHidesAToken` | `scan` |
| A token shape cut over several values is not shown | `TestATokenShapeCutIntoPartsIsRefused` | `respond` |
| Every secret the vault opens is searched for | `TestTheScannerKnowsWhatTheVaultHolds` | `vault` |
| A sign-in that reaches another site than the connection's, or another account, is refused | `TestASignInThatReachesOtherSitesIsRefused` | `mint` |
| Each token request has the form Atlassian documents for its kind: JSON for a code and a refresh, a form for client credentials | `TestAnAtlassianTokenRequestHasOnlyItsOwnFields` | `mint` |
| Every minted access token is searched for | `TestTheScannerKnowsEveryAccessToken` | `mint` |
| A result over its cap is cut and says what was left out | `TestAResultOverItsCapIsCutAndSaysSo` | `respond` |
| A field is cut to its length only after it has been searched, so no part of a secret or token is left by the cut | `TestAFieldIsSearchedBeforeItIsCut` | `respond` |
| A provider's error body never reaches the agent | `TestErrorBodiesAreNotPassedThrough` | `respond` |
| Text someone else wrote cannot close the markers around it | `TestMarkersCannotBeForged` | `respond` |
| Terminal and log output is sanitised | `TestTerminalOutputSanitised` | `safeout` |
| A document that is sent holds only paragraphs, text and line breaks, however the text is written | `TestADocumentIsBuiltFromPlainText` | `adf` |
| A document that is read gives all its text, counts what it does not know and stops at its limits | `TestADocumentIsReadAsText` | `adf` |

## Records and files

| Invariant | Test | Where |
|---|---|---|
| The intent is on disk before the first byte goes to a provider | `TestIntentBeforeNetwork` | `broker` |
| Any edit, deletion, reorder or cut before a checkpoint is detected | `TestChainTamperDetected` | `chain` |
| Verification with a pinned key rejects a chain signed by another | `TestVerifyNeedsPinnedKey` | `chain` |
| Records added to the file while no server ran are reported as unproven, also after the server has signed past them | `TestForgedTailIsNotSignedAway` | `chain` |
| State files are created private and refused if they are not | `TestStateFilesPrivate` | `statefs` |
| A restore into a new host serves the same connections, and its chain goes on from the same head | `TestARestoreIntoANewHostServesTheSameConnections` | `whimsey` |
| A backup holds no stored secret, no key material and no plane token | `TestABackupHoldsNothingUnsealed` | `whimsey` |
| A backup stops at a secret in plain form | `TestABackupStopsAtAnUnsealedSecret` | `backup` |
| A cut or changed archive is refused, wherever it is cut or changed | `TestATruncatedOrChangedArchiveIsRefused` | `backup` |
| A hostile archive writes nothing outside its home | `TestAHostileArchiveWritesNothingOutsideItsHome` | `backup` |
| A restore writes over no home, and a refusal leaves nothing behind | `TestARestoreNeverWritesOverAHome` | `backup` |
| A restore checks the chain against a pinned key and a saved checkpoint | `TestARestoreChecksTheChainAgainstWhatItIsGiven` | `backup` |
| A restored vault opens only with its own key | `TestARestoredVaultNeedsItsKey` | `whimsey` |
| A restore opens no file that a connection file in the archive names outside the restored folders | `TestARestoreOpensNoFileTheArchiveNamesOutsideItsFolders` | `whimsey` |
| The import rules in [overview.md](overview.md) hold | `TestImportRules` | `archtest` |
| The guard is recorded, and the intent is on disk before it goes out | `TestTheGuardIsRecordedAfterTheIntent` | `broker` |
| A chain of the first release still verifies after the new record kind | `TestAChainOfTheFirstReleaseStillVerifies` | `chain` |

## The login helper

The helper runs on the client's host and is described in [login-helper.md](login-helper.md).

| Invariant | Test | Where |
|---|---|---|
| The key cannot be printed, formatted or serialised, and no error holds it | `TestTheAgentKeyNeverPrints` | `agentkey` |
| A key file that others can read, a link, a non-file or a wrong size is refused | `TestAKeyFileOthersCanReadIsRefused` | `agentkey` |
| A login asks for exactly what the file says, signed under the login domain only, with a new nonce and the current time each time | `TestALoginAsksForExactlyWhatWasConfigured` | `agentlogin` |
| A token is used only if a pinned issuer signed it, it is for this agent, key and this plane alone, it is short enough and it holds exactly the scopes asked | `TestATokenIsUsedOnlyIfItIsWhatWasAsked` | `agentlogin` |
| The token is sent to the one Whimsey of the file, to `/mcp` only, and no redirect carries it elsewhere | `TestTheTokenGoesOnlyToTheNamedWhimsey` | `agentlogin` |
| A helper with no scopes and no `all_scopes`, or with both, does not start | `TestAHelperStartsOnlyWithNarrowedScopes` | `login` |
| The helper listens on `127.0.0.1` only, and a file that names any other address is refused | `TestTheHelperListensOnLoopbackOnly` | `login` |
| A request without the pairing secret reaches nothing, and makes no login | `TestNoSecretNoLoginNoCall` | `login` |
| A request from a browser, or with a rebound `Host`, reaches nothing | `TestTheHelperRefusesBrowsers` | `login` |
| Only `POST /mcp` is served | `TestOnlyOneEndpointIsServed` | `login` |
| The client's `Authorization` and every header not listed stop at the helper, and the body is forwarded as it came | `TestOnlyListedHeadersAndTheBodyAsReceived` | `login` |
| An answer is bounded, with listed headers only, and a redirect is an error | `TestAnAnswerIsBoundedAndPlain` | `login` |
| A token is renewed at two thirds of its life, and one with under 30 seconds left is not used | `TestRenewalComesBeforeExpiry` | `login` |
| Requests that wait for a login share one login, and a failed login backs off | `TestOneLoginAtATimeAndBackOff` | `login` |
| Only an answer of `401` is retried, once | `TestOnlyANoTokenAnswerIsRetried` | `login` |
| No token, key or pairing secret is in the journal, the state directory, an error or any output | `TestNoTokenKeyOrSecretIsWrittenDown` | `login` |
| In `stdio` mode no listener is made, and one line is one request | `TestStdioOpensNoPortAndTakesOneLineAtATime` | `login` |
| A helper's tokens end at once when its key is removed, and a token is held to its scopes | `TestRemovingTheKeyEndsTheTokens` | `contracttest` |
| The helper holds no provider credential: it imports none of the packages that do | `TestTheHelperHoldsNoProviderCredential` | `archtest` |

## Leases

The contract is [leases.md](leases.md); these rows hold the part that is built,
GitHub and AWS.

| Invariant | Test | Where |
|---|---|---|
| The shipped policies deny a lease, and it asks even where allowed | `TestLeasesAreDeniedThenAsk` | `shield` |
| Only a listed agent gets a grant, and a grant wider than its connection does not load | `TestAGrantStaysWithinItsConnection` | `config` |
| A GitHub grant without repositories or permissions, or with an empty one, does not load | `TestAGitHubGrantNamesBothBounds` | `config` |
| A tainted session gets no lease, at the call and at resume | `TestNoLeaseForATaintedSession` | `broker` |
| What is lent is new: not the cached token and never a stored credential | `TestALeaseNeverLendsAStoredCredential` | `broker` |
| The value is in one answer: not in the record, the held call, a report or a second resume | `TestALeaseValueIsSentOnce` | `broker` |
| Nothing is sent if the lease was not sealed and recorded | `TestNoLeaseWithoutARecord` | `broker` |
| The value is recognised until the lease ends, across a restart | `TestALeaseValueStaysKnownAfterRestart` | `broker` |
| An overdue lease is revoked when the vault opens | `TestOverdueLeasesAreRevokedFirst` | `broker` |
| A token with more than the grant is revoked and not lent | `TestGitHubThatGrantsMoreIsRevoked` | `broker` |
| What is revoked, removed or changed while a lease is being made stops it | `TestARevokeDuringAnIssueLendsNothing` | `broker` |
| A lease file is sealed and a changed one is refused | `TestLeaseFilesAreSealed` | `lease` |
| No approval given for a request serves after `lease revoke --all` or `revoke` | `TestARevocationEndsApprovedLeaseRequests` | `broker` |
| The approval of a request refused for taint does not serve once the taint is cleared | `TestATaintRefusedApprovalIsSpent` | `broker` |
| Taint or a seal after the lease is recorded withholds the token | `TestWhatChangesBeforeTheAnswerWithholdsIt` | `broker` |
| A revoke that fails is retried though its record cannot be written | `TestAFailedRevokeIsRetriedWithoutARecord` | `broker` |
| An AWS grant is within its connection's bounds, and its session policy names only the grant | `TestAnAWSGrantStaysWithinItsBounds`, `TestALeasePolicyHoldsOnlyTheGrant` | `connector` |
| A session is asked for the minutes approved and no wider than the connection | `TestALeaseAsksNothingWiderThanTheConnection`, `TestASessionIsMadeForALease` | `mint` |
| A session that is not as asked is not lent | `TestASessionThatIsNotAsAskedIsNotLent` | `mint` |
| Revoking an AWS lease prints a deny for that session alone and does not say it ended | `TestAnAWSLeaseRevokeNamesOneSession` | `broker` |
| The command exits 1 and prints that policy | `TestAWSLeaseRevokeAtTheCommandLine` | `whimsey` |
| No approval given before a revocation lends an AWS session, and one being made is not sent | `TestARevocationEndsApprovedAWSLeaseRequests`, `TestARevokeDuringAnAWSIssueLendsNothing` | `broker` |
| The approval of an AWS request refused for taint does not serve later | `TestATaintRefusedAWSApprovalIsSpent` | `broker` |
| Taint or a seal after an AWS lease is recorded sends nothing | `TestWhatChangesBeforeTheAWSAnswerWithholdsIt` | `broker` |
| An AWS approval lends once, and only what was shown | `TestAnAWSApprovalIsForWhatWasShown`, `TestOneAWSLeaseIsSentOnceByTwoResumes` | `broker` |
| The three parts of a lent session are in one answer, and recognised across a restart | `TestAnAWSLeaseValueIsSentOnce` | `broker` |
| An AWS lease file is sealed | `TestAnAWSSessionIsSealed` | `lease` |

## Release 0.2

The guard read, the documents of Atlassian, the login helper and the connectors
for Microsoft 365, Jira and Confluence are in the tables above. The check of this
page reads the owners from `internal/archtest`: a row for a package that is not
in it would fail.

## Who is defended against

| Attacker | Holds | Gets at most |
|---|---|---|
| a misled or hostile agent | its own key | what its roles, the connection's bounds and the approvers allow; data it may read it can repeat elsewhere |
| hostile content in mail, issues or messages | text the agent reads | a request that is held for a person once the agent is tainted |
| a stolen agent token | a bearer token | that agent's rights until it expires or is revoked |
| a network attacker | the wire | nothing over TLS |
| a provider or a fake one | the responses | bounded, filtered, marked text |
| someone who copies the data directory | sealed files | names, kinds, origins and times |
| an operator with admin rights | the socket | can add, rotate and revoke, cannot read a secret or approve a call |

## What Whimsey does not protect against

- **Root on the broker host.** It can read memory, the key file, or replace the
  binary.
- **AgentShield's host or an approver.** Whoever decides the policy or answers
  the approval decides what runs.
- **An approver who does not read.** Whimsey can only show exactly what will
  happen.
- **A person approving an exfiltration that looks normal.** Taint asks; it does
  not judge.
- **Data already returned to an agent.** Whimsey does not follow it.
- **The secret scan** finds stored and minted secrets in a few encodings
  (base64, percent, backslash and hex, three inside one another). It is a last
  net, not a data loss product: a provider that means to get a secret past it
  can reverse, compress or encrypt it. A piece of 19 bytes or more is found
  wherever it lies; shorter parts only where they follow one another. A token
  shape is matched within one value and over values that follow one another,
  and a space ends it. A minted token is
  forgotten when the vault seals or the server stops.
- **The chain's tail** after the last checkpoint can be cut by someone with the
  data directory, and the whole directory can be put back to an earlier state.
  Only a checkpoint saved outside the host shows either, given to `log verify
  --checkpoint`; anchoring comes later.
  Records written while the vault was sealed carry no signature until the same
  server signs a checkpoint.
- **Provider-side rights broader than the bounds** (Slack and Google scopes).
  If a credential leaks by another road, Whimsey's bounds do not apply.
