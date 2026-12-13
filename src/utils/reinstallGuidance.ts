const screens = {
  plugin: { path: 'plugins.php', label: 'Plugins', step: 'Use a fresh package from the plugin publisher.' },
  theme: { path: 'themes.php', label: 'Themes', step: 'Save any customizations and use a fresh package from the theme publisher.' },
  core: { path: 'update-core.php', label: 'WordPress Updates', step: 'Use the option to reinstall your current WordPress version if available.' },
} as const;

export function reinstallGuidance(scope: keyof typeof screens, targetItem: string) {
  const screen = screens[scope];
  return {
    title: 'Review reinstall options',
    targetItem,
    message: 'Review the changes and back up your site first. ' + screen.step +
      ' WebCare Pro leaves the file unchanged. Run a new scan after reinstalling to verify the result.',
    confirmLabel: 'Open ' + screen.label,
    variant: 'info' as const,
    onConfirm: async () => {
      window.location.assign(new URL(screen.path, window.location.href).href);
    },
  };
}
