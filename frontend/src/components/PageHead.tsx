import type { ReactNode } from 'react';

interface Props {
  eyebrow?: string;
  title: string;
  subtitle: string;
  action?: ReactNode;
}

export function PageHead({ eyebrow, title, subtitle, action }: Props) {
  return (
    <div className="page-head">
      <div>
        {eyebrow && <p className="page-eyebrow">{eyebrow}</p>}
        <h1>{title}</h1>
        <p>{subtitle}</p>
      </div>
      {action && <div className="page-head-action">{action}</div>}
    </div>
  );
}
