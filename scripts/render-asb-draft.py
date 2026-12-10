#!/usr/bin/env python3
"""Render the ASB Internet-Draft from its RFCXML source.

Requires xml2rfc for the standard TXT and HTML outputs. The review Markdown
is generated from the same source using Python's standard library.
"""

import argparse
from datetime import date
from pathlib import Path
import subprocess
import xml.etree.ElementTree as ET


def markdown(root):
    anchors = {}
    labels = {}
    for node in root.iter():
        anchor = node.get('anchor')
        if anchor:
            if anchor in anchors:
                raise ValueError(f'duplicate anchor: {anchor}')
            anchors[anchor] = node

    def number_sections(sections, prefix=''):
        for i, node in enumerate(sections, 1):
            number = f'{prefix}.{i}' if prefix else str(i)
            labels[node.get('anchor')] = f'Section {number}'
            number_sections(node.findall('section'), number)

    number_sections(root.findall('middle/section'))
    for i, node in enumerate(root.findall('back/section')):
        letter = chr(ord('A') + i)
        labels[node.get('anchor')] = f'Appendix {letter}'
        number_sections(node.findall('section'), letter)
    for xref in root.iter('xref'):
        if xref.get('target') not in anchors:
            raise ValueError(f'unresolved cross-reference: {xref.get("target")}')

    def inline(node):
        parts = [node.text or '']
        for child in node:
            tag = child.tag
            if tag == 'xref':
                target = child.get('target')
                text = ''.join(child.itertext()).strip()
                if anchors[target].tag == 'reference':
                    rendered = f'[{text or target}](#{target})'
                    if child.get('section'):
                        rendered = f'Section {child.get("section")} of {rendered}'
                else:
                    rendered = f'[{text or labels.get(target, target)}](#{target})'
            elif tag == 'eref':
                url = child.get('target')
                rendered = f'[{inline(child) or url}]({url})'
            elif tag in ('tt', 'code'):
                rendered = f'`{inline(child)}`'
            elif tag in ('em', 'strong'):
                marker = '*' if tag == 'em' else '**'
                rendered = marker + inline(child) + marker
            elif tag == 'br':
                rendered = '<br>'
            else:
                rendered = inline(child)
            parts.extend([rendered, child.tail or ''])
        return ' '.join(''.join(parts).split())

    def block(node, depth=2, number=''):
        tag = node.tag
        if tag == 'section':
            anchor = node.get('anchor')
            heading = f'{number}. ' if number else ''
            output = [f'<a id="{anchor}"></a>\n', '#' * depth + ' ' + heading + inline(node.find('name')) + '\n']
            child_number = 0
            for child in node:
                if child.tag == 'name':
                    continue
                if child.tag == 'section':
                    child_number += 1
                    output.append(block(child, depth + 1, f'{number}.{child_number}'))
                else:
                    output.append(block(child, depth + 1))
            return '\n'.join(output)
        if tag == 't':
            return inline(node) + '\n'
        if tag in ('sourcecode', 'artwork'):
            return '```text\n' + ''.join(node.itertext()).strip('\n') + '\n```\n'
        if tag in ('ul', 'ol'):
            lines = []
            for i, item in enumerate(node.findall('li'), 1):
                marker = '- ' if tag == 'ul' else f'{i}. '
                content = '\n'.join(block(n, depth).rstrip() for n in item)
                lines.append(marker + content.replace('\n', '\n  '))
            return '\n'.join(lines) + '\n'
        if tag == 'dl':
            lines = []
            for child in node:
                if child.tag == 'dt':
                    lines.append('**' + inline(child) + '**')
                elif child.tag == 'dd':
                    lines.append(' '.join(block(n, depth).strip() for n in child))
            return '\n\n'.join(lines) + '\n'
        if tag == 'table':
            caption = node.find('name')
            lines = ['**' + inline(caption) + '**\n'] if caption is not None else []
            rows = node.findall('thead/tr') + node.findall('tbody/tr')
            for i, row in enumerate(rows):
                cells = [inline(cell).replace('|', '\\|') for cell in row]
                lines.append('| ' + ' | '.join(cells) + ' |')
                if i == 0:
                    lines.append('| ' + ' | '.join('---' for _ in cells) + ' |')
            return '\n'.join(lines) + '\n'
        raise ValueError(f'unsupported block element: {tag}')

    front = root.find('front')
    title = inline(front.find('title'))
    d = front.find('date')
    output = [
        '# ' + title + '\n',
        f'Internet-Draft: {root.get("docName")}\n\nIntended status: Informational\n\n'
        f'Author: {front.find("author").get("fullname")}\n\n'
        f'Date: {d.get("day")} {d.get("month")} {d.get("year")}\n',
        'This review copy is generated from the RFCXML source. The TXT and HTML editions include the standard Internet-Draft boilerplate.\n',
        '## Abstract\n',
        '\n'.join(block(t) for t in front.find('abstract')),
    ]
    sections = root.findall('middle/section')
    for i, node in enumerate(sections, 1):
        output.append(block(node, 2, str(i)))
    for i, refs in enumerate(root.findall('back/references'), len(sections) + 1):
        output.append(f'## {i}. {inline(refs.find("name"))}\n')
        for ref in refs.findall('reference'):
            anchor = ref.get('anchor')
            f = ref.find('front')
            authors = []
            for a in f.findall('author'):
                name = a.get('fullname') or ' '.join(filter(None, [a.get('initials'), a.get('surname')])) or a.findtext('organization', '')
                if a.get('role') == 'editor':
                    name += ' (ed.)'
                authors.append(name)
            dt = f.find('date')
            published = ' '.join(filter(None, [dt.get('day'), dt.get('month'), dt.get('year')])) if dt is not None else ''
            series = '; '.join(f'{s.get("name")} {s.get("value")}' for s in ref.findall('seriesInfo'))
            name = inline(f.find('title'))
            target = ref.get('target')
            if target:
                name = f'[{name}]({target})'
            fields = [', '.join(authors), name, series, published, ref.findtext('refcontent', '')]
            output.append(f'<a id="{anchor}"></a>\n\n**[{anchor}]** ' + '. '.join(x for x in fields if x) + '.\n')
    for i, node in enumerate(root.findall('back/section')):
        output.append(block(node, 2, chr(ord('A') + i)))
    a = front.find('author')
    output.append('## Author\n\n' + a.get('fullname') + '\n\n' + a.findtext('organization', '') + '\n\n' + a.findtext('address/email', '') + '\n')
    return '\n'.join(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', nargs='?', type=Path, default=Path(__file__).resolve().parents[1] / 'drafts/draft-okutomi-session-bound-agent-identity-09.xml')
    parser.add_argument('--xml2rfc', default='xml2rfc', help='xml2rfc executable')
    parser.add_argument('--markdown-only', action='store_true')
    args = parser.parse_args()
    root = ET.parse(args.source).getroot()
    args.source.with_suffix('.md').write_text(markdown(root), encoding='utf-8')
    if not args.markdown_only:
        d = root.find('front/date')
        months = ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December']
        draft_date = date(int(d.get('year')), months.index(d.get('month')) + 1, int(d.get('day')))
        subprocess.run([args.xml2rfc, '--v3', '--text', '--html', '--no-network', '--date', str(draft_date), str(args.source)], check=True)


if __name__ == '__main__':
    main()
