import {
  ApplicationCommandType,
  ChannelType,
  ContextMenuCommandBuilder,
  SlashCommandBuilder,
  type SlashCommandSubcommandsOnlyBuilder,
} from 'discord.js';

const textChannels = [ChannelType.GuildText, ChannelType.GuildAnnouncement] as const;

function roleOption(
  option: import('discord.js').SlashCommandRoleOption,
  name: string,
  description: string,
) {
  return option.setName(name).setDescription(description).setRequired(false);
}

function channelOption(
  option: import('discord.js').SlashCommandChannelOption,
  name: string,
  description: string,
) {
  return option
    .setName(name)
    .setDescription(description)
    .setRequired(false)
    .addChannelTypes(...textChannels);
}

export function buildAltCommand(): SlashCommandSubcommandsOnlyBuilder {
  return new SlashCommandBuilder()
    .setName('alt')
    .setDescription('Anti-alt protection: verification, panels, stats and settings')
    .addSubcommand((sub) =>
      sub
        .setName('setup')
        .setDescription('Auto-create or adjust verification roles, channels and policies (Manage Server)')
        .addRoleOption((o) => roleOption(o, 'verified_role', 'Role granted after verification'))
        .addRoleOption((o) => roleOption(o, 'unverified_role', 'Role for members who have not verified'))
        .addRoleOption((o) => roleOption(o, 'quarantine_role', 'Role that locks channels for alt review'))
        .addRoleOption((o) => roleOption(o, 'muted_role', 'Role that locks text and voice channels'))
        .addRoleOption((o) => roleOption(o, 'alt_mod_role', 'Staff role allowed to operate alt panels'))
        .addChannelOption((o) => channelOption(o, 'verify_channel', 'Channel that holds the Verify card'))
        .addChannelOption((o) =>
          channelOption(o, 'staff_alert_channel', 'Private staff channel for alt alerts and panels'),
        )
        .addChannelOption((o) => channelOption(o, 'mod_log_channel', 'Moderation audit log channel'))
        .addStringOption((o) =>
          o
            .setName('vpn_policy')
            .setDescription('How VPN/proxy/Tor connections are handled during verification')
            .setRequired(false)
            .addChoices(
              { name: 'Review (adds risk, still verifies)', value: 'review' },
              { name: 'Block verification until VPN is off', value: 'block_verify' },
              { name: 'Allow (ignore in policy)', value: 'allow' },
            ),
        )
        .addIntegerOption((o) =>
          o
            .setName('min_account_age_hours')
            .setDescription('Accounts younger than this get a risk flag (default 24)')
            .setRequired(false)
            .setMinValue(0)
            .setMaxValue(8760),
        )
        .addIntegerOption((o) =>
          o
            .setName('trust_bypass_days')
            .setDescription('Older accounts ignore single-VPN/new-account noise (default 365)')
            .setRequired(false)
            .setMinValue(0)
            .setMaxValue(3650),
        )
        .addBooleanOption((o) =>
          o
            .setName('auto_action_ban_evasion')
            .setDescription('Auto 24h timeout (or kick) on high-confidence ban evasion; never auto-bans'),
        )
        .addBooleanOption((o) =>
          o.setName('post_verify_card').setDescription('Post or refresh the Verify card (default true)'),
        ),
    )
    .addSubcommand((sub) =>
      sub
        .setName('panel')
        .setDescription('Open the live moderation panel for a member and their linked cluster')
        .addUserOption((o) => o.setName('user').setDescription('Member to inspect').setRequired(true)),
    )
    .addSubcommand((sub) =>
      sub
        .setName('group')
        .setDescription('Open the moderation panel for a cluster tag')
        .addStringOption((o) =>
          o.setName('tag').setDescription('Cluster tag, e.g. 8F3A1C').setRequired(true).setMaxLength(12),
        ),
    )
    .addSubcommand((sub) => sub.setName('stats').setDescription('Show verification, cluster and quota statistics'))
    .addSubcommand((sub) =>
      sub
        .setName('raid')
        .setDescription('Turn raid mode on or off')
        .addStringOption((o) =>
          o
            .setName('mode')
            .setDescription('Raid mode state')
            .setRequired(true)
            .addChoices({ name: 'On', value: 'on' }, { name: 'Off', value: 'off' }),
        ),
    )
    .addSubcommandGroup((group) =>
      group
        .setName('whitelist')
        .setDescription('Manage approved shared-device/household pairs')
        .addSubcommand((sub) =>
          sub
            .setName('add')
            .setDescription('Approve two accounts as a shared-device exception')
            .addUserOption((o) => o.setName('user_a').setDescription('First account').setRequired(true))
            .addUserOption((o) => o.setName('user_b').setDescription('Second account').setRequired(true))
            .addStringOption((o) =>
              o.setName('reason').setDescription('Why this pair is approved').setRequired(false).setMaxLength(200),
            ),
        )
        .addSubcommand((sub) =>
          sub
            .setName('remove')
            .setDescription('Remove a shared-device exception')
            .addUserOption((o) => o.setName('user_a').setDescription('First account').setRequired(true))
            .addUserOption((o) => o.setName('user_b').setDescription('Second account').setRequired(true)),
        )
        .addSubcommand((sub) => sub.setName('list').setDescription('List approved pairs')),
    )
    .addSubcommand((sub) =>
      sub
        .setName('purge')
        .setDescription('Administrator-only: delete stored hashes and events for a user ID')
        .addStringOption((o) =>
          o
            .setName('user_id')
            .setDescription('Discord user ID (17–20 digits)')
            .setRequired(true)
            .setMinLength(17)
            .setMaxLength(20),
        ),
    )
    .addSubcommand((sub) =>
      sub.setName('check-perms').setDescription('Read-only audit of channel permissions for quarantine/muted roles'),
    );
}

export function buildCheckAltsContextCommand(): ContextMenuCommandBuilder {
  return new ContextMenuCommandBuilder()
    .setName('Check Alts')
    .setType(ApplicationCommandType.User);
}

export function commandJson(): unknown[] {
  return [buildAltCommand().toJSON(), buildCheckAltsContextCommand().toJSON()];
}
