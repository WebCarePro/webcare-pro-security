import React from 'react';

export const updraftDenyRule = `location ^~ /wp-content/updraft/ {
    deny all;
}`;

type Props = {
  onCopy: (text: string, key: string) => void;
  copied: boolean;
};

export function NginxBackupGuide({ onCopy, copied }: Props) {
  return (
    <details className="webcare-waf-forensic-accordion">
      <summary>Protect UpdraftPlus backups on Nginx</summary>
      <p>
        Nginx can serve backup files before WordPress runs. If you use UpdraftPlus,
        ask your host to keep backups outside the public site or deny direct access.
      </p>
      <p>
        This optional rule is for the default public path. Confirm the path first.
        For a subdirectory installation or custom folder, ask your host to adjust it.
      </p>
      <pre style={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' }}><code>{updraftDenyRule}</code></pre>
      <button type="button" className="webcare-btn-micro" onClick={() => onCopy(updraftDenyRule, 'updraft-deny')}>
        <span aria-live="polite">{copied ? 'Rule copied' : 'Copy backup rule'}</span>
      </button>
      <p>
        Copying does not change your server. Ask your host to save the current configuration,
        merge the rule into the correct server block, test it and reload Nginx. Verify that
        a harmless test file returns 403 without its contents and that administrator restores
        still work. If needed, restore the saved configuration and keep backups private.
      </p>
    </details>
  );
}
