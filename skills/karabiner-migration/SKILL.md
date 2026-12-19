---
name: karabiner-migration
description: Prepare and restore Karabiner-Elements when moving to another Mac with Apple Migration Assistant. Use for backing up remaps, uninstalling before migration, or reinstalling and testing input after migration.
---

# Karabiner-Elements and Migration Assistant

Use two phases. Migration Assistant can bring over user files and application files. Verify the working installation, macOS permissions, and input devices separately on the new Mac.

Prep prompt: “Help me back up Karabiner-Elements and verify I can use the old Mac without its remaps before I run Migration Assistant.”

## Before Migration Assistant

1. On the source Mac, record the Karabiner version, installation method, active profiles, and any remaps essential for login or navigation. Try a built-in or wired keyboard and pointer with Karabiner disabled. Verify that you can type your password through the normal login prompt without remaps. Re-enable Karabiner if preparation stops here.
2. Back up the entire `~/.config/karabiner` directory to a private location you can reach from the destination without relying on Migration Assistant. If the directory or any of its files are symlinks, also preserve their targets or make a portable copy of their contents. Include scripts and other files referenced by custom rules. Verify the backup opens and contains `karabiner.json`, custom rule assets, and any expected external files. Keep a separate pre-migration recovery backup.
3. With approval to remove the app, use Karabiner-Elements’ built-in uninstaller on the source before the transfer or before taking the backup that will supply it. Keep the verified settings backup. Verify login and basic input after removal. If you are migrating from an existing backup, check its date. A backup taken before removal can still restore the old installation.

## After Migration Assistant

1. Sign in on the destination and test basic input. If a stale Karabiner installation came across, use its supported removal procedure before reinstalling. Install a release compatible with the destination macOS using your normal installer or device-management setup.
2. Follow the installed version’s setup prompts for required macOS permissions and any system-extension approval. Restart if prompted. Verify Karabiner sees the intended keyboard and pointer before enabling custom rules.
3. Save any config already present on the destination. Restore the backed-up `~/.config/karabiner` contents, repair symlinks or referenced paths as needed, and select the intended profile. Verify per-device settings against the destination’s actual devices. Leave unrelated input devices unchanged.
4. Test one basic remap and one custom rule, then test essential shortcuts and basic input after signing out and back in. If a rule breaks input, use the fallback keyboard or pointer to disable the rule and return to the saved destination configuration. Keep the source and backup until the destination passes.
