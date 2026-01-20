import { generateBasicMetadata } from '@/beta/components/metadata';
import { GuidesPage } from '@/beta/components/ui/pages/GuidesPage';
import { betaSiteRoot } from '@/beta/constants';
import type { Metadata } from 'next';

export function generateMetadata(): Metadata {
  return generateBasicMetadata({
    title: 'Walletbeat Guides',
    route: `${betaSiteRoot}/guides`,
    keywordsAfter: ['guides', 'methodology', 'mitmproxy', 'contributing'],
  });
}

export default function Page(): React.JSX.Element {
  return <GuidesPage />;
}
