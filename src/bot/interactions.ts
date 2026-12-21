import { Events, type Interaction } from 'discord.js';
import { handleAltCommand, handleCheckAltsContext } from './command-handlers.js';
import type { BotContext } from './context.js';
import { replyEphemeral } from './helpers.js';
import {
  handlePanelButton,
  handlePanelModal,
  handleSelectInteraction,
} from './panel-interactions.js';

async function routeInteraction(ctx: BotContext, interaction: Interaction): Promise<void> {
  if (interaction.isChatInputCommand()) {
    if (interaction.commandName === 'alt') await handleAltCommand(ctx, interaction);
    return;
  }
  if (interaction.isUserContextMenuCommand()) {
    if (interaction.commandName === 'Check Alts') await handleCheckAltsContext(ctx, interaction);
    return;
  }
  if (interaction.isButton()) {
    if (interaction.customId.startsWith('alt:')) await handlePanelButton(ctx, interaction);
    return;
  }
  if (interaction.isStringSelectMenu()) {
    if (interaction.customId.startsWith('alt:select:')) await handleSelectInteraction(ctx, interaction);
    return;
  }
  if (interaction.isModalSubmit()) {
    if (interaction.customId.startsWith('alt:modal:')) await handlePanelModal(ctx, interaction);
  }
}

export function registerInteractionHandler(ctx: BotContext): void {
  ctx.client.on(Events.InteractionCreate, (interaction) => {
    void routeInteraction(ctx, interaction).catch(() => {
      // Generic message only; never log interaction payloads or raw signals.
      if (interaction.isRepliable()) {
        void replyEphemeral(
          interaction,
          'Something went wrong while processing that. Check the bot permissions and try again.',
        );
      }
    });
  });
}
