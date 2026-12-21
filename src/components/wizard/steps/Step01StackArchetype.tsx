import { __ } from '@wordpress/i18n';
import { ShoppingBag, Users, Briefcase, BookOpen, ShieldCheck } from 'lucide-react';

interface Step01Props {
  archetype: string;
  setArchetype: (archetype: string) => void;
  status: { stack_snapshot?: {detected_ecosystems?: string[]}; affiliate_telemetry?: {is_active?: boolean} } | null;
}

export function Step01StackArchetype({archetype, setArchetype, status}: Step01Props) {
  const detected = status?.stack_snapshot?.detected_ecosystems;
  const profiles = [
    {
      id: 'ecommerce', Icon: ShoppingBag, label: __('Online store', 'webcare-pro-security'),
      desc: __('Choose this for product pages, carts and checkout.', 'webcare-pro-security'),
    },
    {
      id: 'membership', Icon: Users, label: __('Membership or courses', 'webcare-pro-security'),
      desc: __('Choose this for sign-ins, renewals and private lessons.', 'webcare-pro-security'),
    },
    {
      id: 'business', Icon: Briefcase, label: __('Business or services', 'webcare-pro-security'),
      desc: __('For contact forms, bookings and lead generation.', 'webcare-pro-security'),
    },
    {
      id: 'blog', Icon: BookOpen, label: __('Blog or publication', 'webcare-pro-security'),
      desc: __('For articles, comments and feeds.', 'webcare-pro-security'),
    },
  ];

  return <div className="webcare-wizard-step-container webcare-profile">
    <fieldset>
      <legend>{__('What do people use this site for?', 'webcare-pro-security')}</legend>
      <p>{__('Choose the closest match. This adjusts the recommended firewall profile for setup. You can change it before saving.', 'webcare-pro-security')}</p>
      <div className="webcare-profile-choices">
        {profiles.map(({id, Icon, label, desc}) =>
          <label className={archetype === id ? 'is-current' : ''} key={id}>
            <input name="webcare-site-profile" type="radio" checked={archetype === id}
              value={id} onChange={() => setArchetype(id)} />
            <span>
              <strong><Icon size={18} aria-hidden="true" />{label}</strong>
              <span>{desc}</span>
            </span>
          </label>)}
      </div>
    </fieldset>
    <p role="status">{archetype === 'ecommerce' || archetype === 'membership'
      ? __('This selection turns on the commerce compatibility option in your draft. Test checkout and sign-in after saving.', 'webcare-pro-security')
      : __('If a store was detected, setup preserves its commerce compatibility option. Check your most important forms after saving.', 'webcare-pro-security')}</p>
    <details>
      <summary>{__('What did WebCare Pro detect?', 'webcare-pro-security')}</summary>
      {Array.isArray(detected) ? detected.length ?
        <ul>{detected.map(name => <li key={name}><bdi>{name}</bdi></li>)}</ul> :
        <p>{__('No supported integrations were reported. You can still choose a profile.', 'webcare-pro-security')}</p> :
        <p>{__('The integration list is unavailable. Choose a profile based on how you use the site.', 'webcare-pro-security')}</p>}
      {status?.affiliate_telemetry?.is_active && <p>{__('Affiliate tools detected. Test a referral link after setup.', 'webcare-pro-security')}</p>}
    </details>
    <aside>
      <ShieldCheck aria-hidden="true" size={20} />
      <div>
        <h3>{__('Strict Local Mode is on by default', 'webcare-pro-security')}</h3>
        <p>{__('You can scan and review results without an account. Optional services require separate permission. Review your current choices under Privacy.', 'webcare-pro-security')}</p>
      </div>
    </aside>
  </div>;
}
