import { Typography, Divider } from '@mui/material';
import { Box } from '@mui/system';
import React from 'react';
import { NavigationPageLayout } from './NavigationPageLayout';
import {
  navigationAbout,
  navigationFaq,
  navigationFarcasterChannel,
  navigationGuides,
  navigationHome,
  navigationRepository,
} from '../../navigation';
import { type NonEmptyArray, nonEmptyConcat, nonEmptyMap } from '@/beta/types/utils/non-empty';
import type { NavigationContentItem } from '../organisms/Navigation';
import ArticleIcon from '@mui/icons-material/Article';
import { MarkdownBox } from '../atoms/MarkdownBox';
import { AnchorHeader } from '../atoms/AnchorHeader';

interface GuideEntry {
  anchor: string;
  title: string;
  navTitle: string;
  contentMarkdown: string;
}

const guides: NonEmptyArray<GuideEntry> = [
  {
    anchor: 'mitmproxy-guide',
    title: 'Analyzing Wallet Network Traffic with mitmproxy',
    navTitle: 'mitmproxy Guide',
    contentMarkdown: `
      This guide explains how to use [mitmproxy](https://mitmproxy.org/) to analyze
      the network traffic of Ethereum wallets. This is useful for verifying what
      data a wallet sends to third-party servers.

      ## Why Analyze Wallet Traffic?

      Walletbeat evaluates wallets on their privacy practices, including what user
      data is sent to external servers. To objectively measure this, we analyze
      actual network traffic using mitmproxy, a free and open-source interactive
      HTTPS proxy.

      ## Prerequisites

      * A computer with Python installed
      * The wallet you want to analyze (browser extension or mobile app)
      * Basic familiarity with the command line

      ## Installation

      Install mitmproxy using pip:

      \`\`\`bash
      pip install mitmproxy
      \`\`\`

      Or download it directly from [mitmproxy.org](https://mitmproxy.org/).

      ## Basic Setup

      1. **Start mitmproxy** by running \`mitmproxy\` in your terminal
      2. **Configure your device** to use the proxy (default: localhost:8080)
      3. **Install the mitmproxy CA certificate** to decrypt HTTPS traffic

      ## Analyzing Browser Extension Wallets

      For browser extension wallets:

      1. Configure your browser to use the mitmproxy as its HTTP/HTTPS proxy
      2. Install the mitmproxy certificate in your browser's certificate store
      3. Use the wallet normally while mitmproxy captures all traffic
      4. Look for requests containing sensitive data like:
         * IP addresses sent to third parties
         * Wallet addresses shared with analytics services
         * Transaction data sent to non-essential endpoints

      ## Analyzing Mobile Wallets

      For mobile wallet apps:

      1. Configure your mobile device to use mitmproxy as its proxy
      2. Install the mitmproxy CA certificate on your device
      3. Note: Some apps use certificate pinning which prevents interception
      4. For Android, you may need a rooted device or use tools like Frida

      ## What to Look For

      When analyzing wallet traffic, pay attention to:

      * **RPC requests**: Which RPC endpoints does the wallet use?
      * **Analytics**: Does the wallet send data to analytics services?
      * **Third-party APIs**: What external services does the wallet contact?
      * **Sensitive data**: Are wallet addresses, IP addresses, or other
        identifying information being shared?

      ## Reporting Findings

      If you discover privacy-related findings about a wallet's network behavior,
      consider [contributing to Walletbeat](https://github.com/fluidkey/walletbeat)
      to help document wallet privacy practices.
    `,
  },
  {
    anchor: 'contributing-guide',
    title: 'Contributing to Walletbeat',
    navTitle: 'Contributing',
    contentMarkdown: `
      This guide explains how to contribute wallet research and data to Walletbeat.

      ## Types of Contributions

      There are several ways to contribute to Walletbeat:

      * **Adding new wallets**: Research and document wallets not yet in Walletbeat
      * **Updating existing data**: Keep wallet information current as wallets evolve
      * **Improving methodology**: Help refine how wallets are evaluated
      * **Code contributions**: Improve the Walletbeat website itself

      ## How Wallet Data is Structured

      Wallet data in Walletbeat is stored in TypeScript files that define:

      * Basic wallet information (name, icon, supported platforms)
      * Attribute ratings with supporting evidence
      * References to source code, documentation, or research

      ## Research Process

      When researching a wallet, consider:

      1. **Source code review**: Is the wallet open source? What does the code reveal?
      2. **Documentation review**: What does official documentation say?
      3. **Network analysis**: What data does the wallet send? (See the mitmproxy guide)
      4. **Feature testing**: Test features directly in the wallet

      ## Submitting Contributions

      1. Fork the [Walletbeat repository](https://github.com/fluidkey/walletbeat)
      2. Create a branch for your changes
      3. Make your changes following existing patterns in the codebase
      4. Submit a pull request with a clear description of your research

      ## Code of Conduct

      * Be objective and fact-based in assessments
      * Provide evidence for all claims
      * Respect wallet developers and the community
      * Follow existing code patterns and conventions
    `,
  },
];

function Guide({ entry }: { entry: GuideEntry }): React.JSX.Element {
  return (
    <Box key={entry.anchor}>
      <AnchorHeader
        id={entry.anchor}
        variant="h3"
        marginTop="1rem"
        marginBottom="1rem"
      >
        <ArticleIcon /> {entry.title}
      </AnchorHeader>
      <MarkdownBox pTypography={{ variant: 'body1' }}>{entry.contentMarkdown}</MarkdownBox>
    </Box>
  );
}

function GuidesList(): React.JSX.Element {
  return (
    <>
      {guides.map((entry, index) => (
        <React.Fragment key={entry.anchor}>
          {index === 0 ? null : (
            <Divider
              orientation="horizontal"
              variant="middle"
              flexItem={true}
              sx={{
                marginTop: '2rem',
                marginBottom: '2rem',
                marginLeft: '10%',
                marginRight: '10%',
              }}
            />
          )}
          <Guide entry={entry} />
        </React.Fragment>
      ))}
    </>
  );
}

export function GuidesPage(): React.JSX.Element {
  return (
    <NavigationPageLayout
      groups={[
        {
          id: 'nav',
          items: [navigationHome],
          overflow: false,
        },
        {
          id: 'guides-group',
          items: nonEmptyConcat<NavigationContentItem>([
            [
              {
                id: 'guides',
                title: navigationGuides.title,
                icon: navigationGuides.icon,
                contentId: 'guidesHeader',
              },
            ],
            nonEmptyMap(guides, guide => ({
              id: guide.anchor,
              title: guide.navTitle,
              icon: <ArticleIcon />,
              contentId: guide.anchor,
            })),
          ]),
          overflow: true,
        },
        {
          id: 'rest-of-nav',
          items: [navigationFaq, navigationAbout, navigationRepository, navigationFarcasterChannel],
          overflow: false,
        },
      ]}
    >
      <Typography id="guidesHeader" variant="h1">
        Walletbeat Guides
      </Typography>
      <Typography variant="body1" sx={{ marginTop: '1rem', marginBottom: '1rem' }}>
        These guides explain the methodology and tools used to evaluate wallets on Walletbeat.
      </Typography>
      <Box maxWidth="75vw" display="flex" flexDirection="column" alignItems="stretch">
        <GuidesList />
      </Box>
    </NavigationPageLayout>
  );
}
