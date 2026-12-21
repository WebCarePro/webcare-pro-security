import { useId } from '@wordpress/element';

// Decorative landscape only. The status and its evidence are always rendered as text.
export function CoastalScene() {
  const id = useId();
  const paint = (name: string) => `url(#${id}-${name})`;
  return (
    <svg className="webcare-coast" aria-hidden="true" focusable="false" viewBox="0 0 640 292" fill="none">
      <defs>
        <linearGradient id={id+'-sea'} x2="0" y2="1">
          <stop stopColor="var(--coast-haze)" />
          <stop offset="1" stopColor="var(--coast-sea)" />
        </linearGradient>
        <linearGradient id={id+'-light'}>
          <stop stopColor="var(--coast-sun)" stopOpacity="0" />
          <stop offset="1" stopColor="var(--coast-sun)" />
        </linearGradient>
        <linearGradient id={id+'-tower'}>
          <stop stopColor="var(--coast-foam)" />
          <stop offset=".42" stopColor="var(--coast-foam)" />
          <stop offset=".45" stopColor="var(--coast-haze)" />
          <stop offset="1" stopColor="var(--coast-far)" />
        </linearGradient>
        <path id={id+'-pine'} d="M0 0L-9 25L-5 23L-13 40L-7 38L-17 59L-2 56V65H2V56L17 59L8 38L13 40L5 22L9 25Z"/>
      </defs>
      <circle cx="303" cy="132" r="79" fill="var(--coast-sun)" opacity=".14"/>
      <circle cx="303" cy="132" r="61" fill="var(--coast-sun)" opacity=".34"/>
      <circle cx="303" cy="132" r="47" fill="var(--coast-sun)"/>
      <g fill="var(--coast-foam)" opacity=".68">
        <path d="M132 94q9-5 24-4 16-23 35-5 15-6 27 4 18-1 27 5Z"/>
        <path d="M466 67q8-6 26-6 15-21 35-6 24-9 38 6 14-2 30 6Z"/>
        <path d="M205 121q10-3 24-3 12-10 21-3 12-4 25 3l39 3Z"/>
      </g>
      <g stroke="var(--coast-deep)" strokeLinecap="round" strokeWidth="2.2">
        <path d="M262 68q8-1 12 6 3-8 11-9M303 47q10 0 15 8 2-9 11-12M330 82q5-2 10 3 1-6 6-7"/>
      </g>
      <path fill="var(--coast-far)" opacity=".62" d="M0 150Q79 93 165 150T312 159Q370 110 451 143T576 120L640 83V210H0Z"/>
      <path fill="var(--coast-mid)" opacity=".57" d="M0 132Q90 113 140 147T251 180Q319 178 386 149T529 150L640 112V215H0Z"/>
      <path fill="var(--coast-mid)" d="M0 178Q67 130 152 181T298 202L397 192Q540 176 640 122V224H0Z"/>
      <path d="M0 201H640V292H0Z" fill={paint('sea')}/>
      <g stroke="var(--coast-foam)" opacity=".8" strokeWidth="2.5" strokeLinecap="round">
        <path d="M243 212h84m-58 7h31m12 1h53m-99 8h54m-28 8h15m-74 5h35m10 9h46m-93 11h74m26 9h32m-95 11h17M61 225h72m16-9h34m-53 38h90m-41 17h32m141-44h100m-84 13h33m-48 12h76"/>
      </g>
      <g className="webcare-coast-boat">
        <path fill="var(--coast-deep)" d="M192 234h37l-8 6h-23Z"/>
        <path fill="var(--coast-foam)" d="M213 200v31h-19Z"/>
        <path fill="var(--coast-sun)" d="M216 208l11 23h-11Z"/>
      </g>
      <g fill="var(--coast-deep)">
        <path d="M380 211l18-16 23-6 11-12 44-8 18 7 12-6 16 2 48-15 70-5v79l-31 8-26-8-54-2-40-7-72-3Z"/>
        <path fill="var(--coast-mid)" d="M380 211l18-16 23-6 11-12 44-8 18 7 12-6 16 2 48-15-15 24-44 6-17-4-38 2-20 6-23 5-5 14Z"/>
        <path fill="var(--coast-mid)" d="M424 217l15-23 16-4-8 12-3 14Zm52-31-6 21-11 6 7-22Zm29 3-6 27 32-23Z"/>
        <use href={'#'+id+'-pine'} transform="translate(416 147) scale(.68)"/>
        <use href={'#'+id+'-pine'} transform="translate(433 124) scale(.91)"/>
        <use href={'#'+id+'-pine'} transform="translate(551 125) scale(.76)"/>
        <use href={'#'+id+'-pine'} transform="translate(533 146) scale(.46)"/>
        <use href={'#'+id+'-pine'} transform="translate(580 95) scale(1.16)"/>
      </g>
      <g transform="translate(470 49)">
        <path className="webcare-coast-beam" d="M-9 21L-224-19V78L-9 34Z" fill={paint('light')}/>
        <path d="M-14 40H14L24 127H-24Z" fill={paint('tower')}/>
        <path d="M-17 66L17 60 19 78-19 85Z" fill="var(--coast-roof)"/>
        <path d="M-4 124v-15a5 5 0 0 1 10 0v15M-3 56v-6a3 3 0 0 1 6 0v6M-3 95v-6a3 3 0 0 1 6 0v6" fill="var(--coast-ink)"/>
        <rect x="-11" y="17" width="22" height="21" rx="2" fill="var(--coast-sun)" stroke="var(--coast-ink)" strokeWidth="3"/>
        <path d="M-16 17L0 4 16 17ZM-19 37H19L14 44H-14Z" fill="var(--coast-ink)"/>
        <path d="M0-3V6M-17 37V30H17V37M-5 18V36M5 18V36" stroke="var(--coast-ink)" strokeWidth="2"/>
        <path d="M19 101h29v21H19z" fill="var(--coast-haze)"/>
        <path d="M18 102l9-14h16l13 14Z" fill="var(--coast-roof)"/>
        <path d="M29 122v-11h6v11m5-8v-6h4v6" fill="var(--coast-ink)"/>
      </g>
      <path d="M350 292l39-18 50-6 41-20 38-3 44-22 78-13v82Z" fill="var(--coast-deep)"/>
      <g fill="var(--coast-ink)">
        <use href={'#'+id+'-pine'} transform="translate(627 51) scale(2.88)"/>
        <use href={'#'+id+'-pine'} transform="translate(581 121) scale(1.9)"/>
        <use href={'#'+id+'-pine'} transform="translate(543 174) scale(1.35)"/>
        <use href={'#'+id+'-pine'} transform="translate(512 210) scale(.8)"/>
        <use href={'#'+id+'-pine'} transform="translate(480 239) scale(.46)"/>
        <path d="M418 292l40-20 61-9 30-19 24 2 25-23 42-12v81Z"/>
      </g>
    </svg>
  );
}
