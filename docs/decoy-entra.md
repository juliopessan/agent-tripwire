# Plant one decoy in Microsoft Entra ID

Use a test tenant first. You need permission to register applications and read logs.

1. **Register an app** with a believable name, such as `svc-backup-prod`. Use a
   single-tenant app and create its service principal.
2. **Give it nothing.** No API permissions, no Azure roles, no group membership. Check
   that your tenant does not grant access to every service principal by default.
3. **Create a client secret** with a short expiry. Put the renewal in your calendar: an
   expired decoy still logs failures, but looks less convincing.
4. **Plant it** where an intruder would look and your systems never do: a private
   repository, an internal wiki, or a vault entry nobody uses. Start private. A decoy in
   a public repository draws constant noise and may be revoked by secret scanning.
5. **Document it** for your security team, outside the place where it is planted.
6. **Add its service principal object ID** to `decoys` in `policies/default.toml`.
7. **Turn on service principal sign-in logs** in the Entra diagnostic settings.
8. **Test it:** sign in once with the decoy and time how long the log takes to arrive.
   Pass that number to `tripwire evaluate --delay <seconds>`.

Step 8 gives you the most important number in this project.
