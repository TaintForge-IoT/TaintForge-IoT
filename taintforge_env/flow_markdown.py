"""Conditional effects for flat Markdown blocks rendered as HTML.

Accept only the grammar whose bytes and source offsets we can check. In
particular, reject nested blocks, ambiguous indentation and complex inlines.
This is a predictor of CLI bytes and is not an HTML sanitizer.
"""
import re

_LIMIT = 4096
_HEADING = re.compile(br'(#{1,6})(?=[ \t]|$) *(.*)')
_LIST = re.compile(br'([-+*])(?:[ \t](.*))?')
_ORDERED = re.compile(br'([0-9]{1,9})\.(?: (.*))?')
_UNSAFE = re.compile(br'^(?:[ >]|[-+*](?: |$)|[0-9]{1,9}[.)](?: |$)|[=~-]+$)')
# A delimiter that appears only once cannot form a pair. Reject ambiguous
# runs that might pair across inline spans or lines.
_INLINE = re.compile(
    br'(?P<bold>\*\*|__)(?P<strong>[A-Za-z0-9]+[!?.,:;]?)(?P=bold)'
    br'|(?P<uneven>[*_])(?P<word>[A-Za-z0-9]+)(?P=uneven){2}(?=[ !?.,:;]|$)'
    br'|(?P<mark>[*_])(?P<em>[A-Za-z0-9]+)(?P=mark)'
    br'|\x60(?P<code>[A-Za-z0-9 .-]+)\x60'
    br'|\[(?P<label>[A-Za-z0-9 .-]+)\]\((?P<href>[A-Za-z0-9./_-]+)\)'
    br'|<(?P<element>[a-z]+)>[A-Za-z0-9]+</(?P=element)>'
    br'|!(?!\[)'  # Ordinary punctuation, excluding the start of an image.
    br'|(?P<amp>&amp;|&(?!#|[A-Za-z][A-Za-z0-9]*;))'
    br'|(?<=[A-Za-z0-9])(?:[*_]|(?P<tick>\x60))(?= |$)'
    br'|(?P<isolated>[*_\x60~])'
    br'|\]|(?P<quote>")'
    br'|([^"*_&<>\x60\[\]\\!~\r\n]+)'
)


def _blocks(data):
    if (type(data) is not bytes or len(data) > _LIMIT
            or any(b == 127 or (b < 32 and b not in b'\t\n\r') for b in data)):
        return None
    try:
        data.decode('utf-8')
    except UnicodeDecodeError:
        return None
    buf = bytearray()
    labels = []
    forms = set()
    counts = {m: data.count(m) for m in (b'*', b'_', b'\x60', b'~')}
    paired = {b'*': 0, b'_': 0}

    def emit(value, pos=None):
        buf.extend(value)
        if pos is None:
            labels.extend([()] * len(value))
        else:
            labels.extend((i,) for i in range(pos, pos + len(value)))

    def inline(text, offset):
        pos = 0
        while pos < len(text):
            m = _INLINE.match(text, pos)
            if not m:
                return False
            pos = m.end()

            def copy(group):
                emit(m[group], offset + m.start(group))

            if m.lastgroup in ('strong', 'em', 'code'):
                if m['code'] and m['code'].strip() != m['code']:
                    return False
                if not m['code']:
                    before = text[max(0, m.start()-1):m.start()]
                    after = text[m.end():m.end()+1]
                    marker = text[m.start():m.start()+1]
                    if before.isalnum() or after.isalnum() or before == marker or after == marker:
                        return False
                    paired[marker] += 2 * len(m['mark'] or m['bold'])
                tag = m.lastgroup.encode('ascii')
                emit(b'<' + tag + b'>')
                # The inline tokenizer handles an image opener separately.
                # A literal '!' before the closing run is emitted unlabelled.
                if m['strong'] and m['strong'].endswith(b'!'):
                    emit(m['strong'][:-1], offset + m.start('strong'))
                    emit(b'!')
                else:
                    copy(m.lastgroup)
                emit(b'</' + tag + b'>')
            elif m['word']:
                # A run of one followed by two cannot pair if the first
                # delimiter is both opener and closer (the rule of three).
                if counts[m['uneven']] - paired[m['uneven']] != 3:
                    return False
                before = text[max(0, m.start()-1):m.start()]
                if before.isalnum():
                    copy(0)
                elif before.isascii():
                    emit(b'<em>')
                    copy('word')
                    emit(b'</em>')
                    emit(m['uneven'], offset + m.end() - 1)
                else:
                    return False
            elif m['tick'] or m['isolated']:
                if counts[m[0]] != 1:
                    return False
                copy(0)
            elif m['label']:
                emit(b'<a href="')
                copy('href')
                emit(b'">')
                copy('label')
                emit(b'</a>')
            elif m['quote']:
                emit(b'&quot;')
            elif m['amp']:
                emit(b'&amp;')
            elif m['element'] and m.start() == 0:  # Potential start of a raw HTML block.
                return False
            else:
                copy(0)
        return True

    current = b''
    blank_after_list = False
    # Leave a list item open until the next line establishes whether
    # it continues the same paragraph, starts another item or ends the list.
    closer = {b'': b'', b'p': b'</p>\n', b'>': b'</p>\n</blockquote>\n',
              b'ol': b'</li>\n</ol>\n',
              b'-': b'</li>\n</ul>\n', b'*': b'</li>\n</ul>\n', b'+': b'</li>\n</ul>\n'}
    offset = 0
    for line in data.splitlines(keepends=True):
        text = line.rstrip(b'\r\n')
        start = offset
        offset += len(line)
        if not text.strip(b' \t'):
            blank_after_list |= current in (b'-', b'*', b'+', b'ol')
            emit(closer[current])
            current = b''
            continue
        if text.startswith(b' '):
            if current in (b'-', b'+', b'*'):
                # One space cannot start a nested block under these markers.
                # Only recognize a simple continuation of the active item.
                if not text[1:2].isalnum() or _UNSAFE.match(text[1:]):
                    return None
            elif current not in (b'', b'p') or text.startswith(b'    '):
                return None
            start += len(text) - len(text.lstrip(b' '))
            text = text.lstrip(b' ')
        heading = _HEADING.fullmatch(text)
        item = _LIST.fullmatch(text)
        ordered = _ORDERED.fullmatch(text)
        # Only a list starting with one can interrupt an open paragraph.
        # A later marker with another number remains literal in that case.
        literal = bool(ordered and current == b'p' and int(ordered[1]) != 1)
        if heading:
            kind = b'h'
            content = heading[2]
        elif ordered and not literal:
            if (blank_after_list or current not in (b'', b'p', b'ol')
                    or (current != b'ol' and int(ordered[1]) != 1)):
                return None
            kind, content = b'ol', ordered[2] or b''
            item = ordered
        elif item:
            if blank_after_list:
                return None
            kind, content = item.groups()
            content = content or b''
        elif text == b'>' or text.startswith(b'> '):
            kind, content = b'>', text[2:]
        else:
            kind, content = current or b'p', text

        blank_after_list = False
        start += len(text) - len(content)
        if not content and not heading:
            # A bare marker does not license an unindented continuation.
            # Exclude ambiguous setext headings and adjacent empty items.
            if current or (offset < len(data) and data[offset] in b' \t>+-*'):
                return None
            if ordered:
                emit(b'<ol>\n<li></li>\n</ol>\n')
                blank_after_list = True
            elif item:
                emit(b'<ul>\n<li></li>\n</ul>\n')
                blank_after_list = True
            elif kind == b'>':
                emit(b'<blockquote>\n</blockquote>\n')
            else:
                return None
            continue
        if heading:
            head = content.rstrip(b'#')
            if len(head) < len(content) and head.endswith(b' '):
                content = head.rstrip(b' ')
        if ((not literal and _UNSAFE.match(content)) or (content.startswith(b'#') and _HEADING.fullmatch(content))
                or (b'\t' in content and not (heading and content.startswith(b'\t')))):
            return None
        hard = content.endswith(b'  ') and kind == b'p'
        if hard and (offset == len(data) or data[offset] in b' \r\n#>-+*'):
            return None
        if hard:
            content = content[:-2]
        if content.endswith(b' '):
            return None
        if kind != current:
            emit(closer[current])
            if kind == b'ol':
                emit(b'<ol>\n')
            elif item:
                emit(b'<ul>\n')
            elif kind == b'>':
                emit(b'<blockquote>\n<p>')
            elif kind == b'p':
                emit(b'<p>')
        elif item:
            emit(b'</li>\n')
        else:
            emit(b'\n')
        if heading:
            tag = b'h' + str(len(heading[1])).encode('ascii')
            emit(b'<' + tag + b'>')
        elif item:
            emit(b'<li>')
        if not inline(content, start):
            return None
        if heading:
            emit(b'</' + tag + b'>\n')
        elif hard:
            emit(b'<br>')
        current = b'' if heading else kind
        forms.add(b'ul' if kind in (b'-', b'*', b'+') else kind)
        if len(buf) > _LIMIT:
            return None
    emit(closer[current])
    if len(buf) > _LIMIT:
        return None
    return bytes(buf), tuple(labels), forms


def render_markdown(data: bytes) -> bytes | None:
    result = _blocks(data)
    return None if result is None else result[0]


def matches_markdown(data, stdout, labels, predicates):
    result = _blocks(data)
    return bool(result is not None and stdout and result[0] == stdout
                and result[1] == tuple(labels) and predicates == (1 << len(data)) - 1)


def supports_markdown(cases):
    forms = set()
    for case in cases:
        if not matches_markdown(*case):
            return False
        forms.update(_blocks(case[0])[2])
    return len(forms) >= 3 and len({c[1] for c in cases}) >= 3
