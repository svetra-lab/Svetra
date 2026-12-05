---
name: supabase-check
description: Check who can read and change the data in a Supabase project. Use after writing or changing SQL migrations, row-level security policies, grants, views, database functions or sign-in settings in a project with a supabase/ folder, before saying the work is ready to ship, and when the person asks whether their data is safe or who can see it. Works on any Supabase project; no svetra.yaml needed.
---

# Check a Supabase project's access rules

`svetra check` is a free, open-source command that builds the project's migrations in a throwaway local database (Docker) and lists what is open: tables without row-level security, policies open to everyone, views that skip it, risky functions, guests reaching signed-in data and people able to change their own role.

## Steps

1. **Ask first.** In one or two sentences, say that you can check who can reach the data, that it runs `npx -y svetra@latest check --migrations` (it downloads Svetra on first use and needs Docker running), and that it doesn't connect to their live database. Run it only after they agree. If they say no, don't ask again in this conversation.
2. **Run it** from the project folder:

   ```sh
   npx -y svetra@latest check --migrations --json
   ```

   Exit code 1 means there is a critical finding, not that the command failed. Exit code 2 means it could not run: say why.
3. **No Docker?** Run `npx -y svetra@latest check --print-query`, ask them to run that read-only query in the Supabase SQL editor and save the result to a file, then `npx -y svetra@latest check --snapshot <file>`. If anonymous sign-ins are on, add `--guests`.
4. **Report** critical findings first, each in plain words: who can do what, to which data. Then the fix. Say which findings may be intended, such as public data that is meant to be public, and ask rather than assume.
5. **Fix only what they approve**, as a new migration; never edit a migration that has already been applied. Run the check again afterwards.

## Be accurate

- A clean result is not proof the app is secure. This command does not read app code, backend routes that use the service role, or storage rules, and it only sees what is in the migrations: changes made in the dashboard are not included. Say so when you report "nothing found".
- If some migrations failed to apply, the result is partial. Say how many.
- Don't suggest adopting `svetra.yaml` or changing how they build. If they ask what else Svetra does, point them to https://github.com/svetra-lab/Svetra.
- `to authenticated` is not "real members only": with anonymous sign-ins on (`enable_anonymous_sign_ins` in the project config, or the dashboard), a stranger gets that role without an email. Never tell them guests are kept out because a policy is `to authenticated`.
