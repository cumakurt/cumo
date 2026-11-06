// SPDX-License-Identifier: AGPL-3.0-only
//! Conservative static GET-call candidates. No JavaScript is evaluated.
use std::collections::BTreeSet;
pub(super) const MAX_SCRIPT_ASSETS: usize = 32;
/// Large minified SPA bundles are common; the token budget below is the real bound.
const MAX_SOURCE_BYTES: usize = 8 * 1_048_576;
const MAX_TOKENS: usize = 1_048_576;
const MAX_ROUTES: usize = 64;
/// Maximum query parameter names retained from one static GET call.
const MAX_PARAMS: usize = 8;
#[derive(Debug, PartialEq)]
enum Token<'a> {
    Identifier(&'a str),
    Literal(&'a str),
    Punctuation(u8),
    Unknown,
}
pub(super) struct Extraction {
    pub routes: Vec<String>,
    pub limited: bool,
}
fn identifier(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$')
}
// Only expression-ending contexts can establish division. Control statement
// parentheses remain regexp-start contexts, even when nested or separated by comments.
fn division_context(previous: Option<&Token<'_>>, closed_control: bool) -> bool {
    match previous {
        Some(Token::Identifier(name)) => !matches!(
            *name,
            "return"
                | "throw"
                | "case"
                | "delete"
                | "void"
                | "typeof"
                | "instanceof"
                | "in"
                | "of"
                | "yield"
                | "await"
                | "new"
                | "else"
                | "do"
                | "if"
                | "while"
                | "for"
                | "with"
                | "switch"
                | "catch"
                | "function"
                | "class"
                | "extends"
                | "var"
                | "let"
                | "const"
                | "break"
                | "continue"
                | "debugger"
                | "try"
                | "finally"
                | "default"
                | "import"
                | "export"
                | "enum"
                | "implements"
                | "interface"
                | "package"
                | "private"
                | "protected"
                | "public"
                | "static"
                | "async"
                | "as"
                | "from"
                | "get"
                | "set"
                | "satisfies"
                | "type"
                | "declare"
                | "abstract"
                | "assert"
                | "asserts"
                | "namespace"
                | "using"
        ),
        Some(Token::Literal(_)) | Some(Token::Punctuation(b']')) => true,
        Some(Token::Punctuation(b')')) => !closed_control,
        Some(Token::Punctuation(byte)) => byte.is_ascii_digit(),
        _ => false,
    }
}
fn control_parenthesis(tokens: &[Token<'_>]) -> bool {
    matches!(
        tokens.last(),
        Some(Token::Identifier(
            "if" | "while" | "for" | "with" | "switch" | "catch"
        ))
    ) || matches!(
        tokens,
        [.., Token::Identifier("for"), Token::Identifier("await")]
    )
}
fn tokens(source: &[u8]) -> (Vec<Token<'_>>, bool) {
    let mut result = Vec::new();
    let mut at = 0;
    let mut parentheses = Vec::new();
    let mut closed_control = true;
    while at < source.len() && result.len() < MAX_TOKENS {
        let byte = source[at];
        if byte.is_ascii_whitespace() {
            at += 1;
            continue;
        }
        if source[at..].starts_with(b"//") {
            at += 2;
            while at < source.len() && !matches!(source[at], b'\r' | b'\n') {
                at += 1;
            }
            continue;
        }
        if source[at..].starts_with(b"/*") {
            at += 2;
            while at + 1 < source.len() && !source[at..].starts_with(b"*/") {
                at += 1;
            }
            if at + 1 >= source.len() {
                return (result, true);
            }
            at += 2;
            continue;
        }
        if matches!(byte, b'\'' | b'"' | b'`') {
            at += 1;
            let start = at;
            let mut literal = true;
            while at < source.len() && source[at] != byte {
                if source[at] == b'\\' {
                    literal = false;
                    at = (at + 2).min(source.len());
                    continue;
                }
                if matches!(source[at], b'\r' | b'\n')
                    || (byte == b'`' && source[at..].starts_with(b"${"))
                {
                    literal = false;
                }
                at += 1;
            }
            if at == source.len() {
                return (result, true);
            }
            let token = if literal && at - start <= 1024 {
                std::str::from_utf8(&source[start..at])
                    .ok()
                    .map(Token::Literal)
                    .unwrap_or(Token::Unknown)
            } else {
                Token::Unknown
            };
            result.push(token);
            at += 1;
            continue;
        }
        if byte == b'/'
            && !matches!(
                result.as_slice(),
                [
                    ..,
                    Token::Identifier("break" | "continue"),
                    Token::Identifier(_)
                ]
            )
            && division_context(result.last(), closed_control)
        {
            result.push(Token::Punctuation(byte));
            at += 1;
            continue;
        }
        // Regexp bodies are opaque. Block/object endings and unsupported syntax
        // keep the conservative regexp interpretation rather than exposing text as calls.
        if byte == b'/' {
            at += 1;
            let mut bracket = false;
            let mut closed = false;
            while at < source.len() {
                if source[at] == b'\\' {
                    at = (at + 2).min(source.len());
                    continue;
                }
                if source[at] == b'[' {
                    bracket = true;
                } else if source[at] == b']' {
                    bracket = false;
                }
                if source[at] == b'/' && !bracket {
                    at += 1;
                    closed = true;
                    break;
                }
                if matches!(source[at], b'\n' | b'\r') {
                    break;
                }
                at += 1;
            }
            if !closed {
                return (result, true);
            }
            result.push(Token::Unknown);
            continue;
        }
        if identifier(byte) && !byte.is_ascii_digit() {
            let start = at;
            at += 1;
            while at < source.len() && identifier(source[at]) {
                at += 1;
            }
            result.push(Token::Identifier(
                std::str::from_utf8(&source[start..at]).expect("ASCII identifier"),
            ));
            continue;
        }
        if byte == b'(' {
            parentheses.push(control_parenthesis(&result));
        } else if byte == b')' {
            closed_control = parentheses.pop().unwrap_or(true);
        }
        result.push(Token::Punctuation(byte));
        at += 1;
    }
    (result, at < source.len())
}
pub(super) fn extract(source: &[u8]) -> Extraction {
    if source.len() > MAX_SOURCE_BYTES {
        return Extraction {
            routes: vec![],
            limited: true,
        };
    }
    let (tokens, mut limited) = tokens(source);
    let mut delimiters = Vec::new();
    for token in &tokens {
        match token {
            Token::Punctuation(byte @ (b'(' | b'[' | b'{')) => delimiters.push(*byte),
            Token::Punctuation(byte @ (b')' | b']' | b'}')) => {
                let expected = match byte {
                    b')' => b'(',
                    b']' => b'[',
                    _ => b'{',
                };
                if delimiters.pop() != Some(expected) {
                    limited = true;
                    break;
                }
            }
            _ => {}
        }
    }
    if limited || !delimiters.is_empty() {
        return Extraction {
            routes: vec![],
            limited: true,
        };
    }
    let mut routes = BTreeSet::new();
    for index in 0..tokens.len() {
        let tail = &tokens[index..];
        let direct_fetch = !matches!(
            index
                .checked_sub(1)
                .and_then(|previous| tokens.get(previous)),
            Some(Token::Punctuation(b'.')) | Some(Token::Identifier("new"))
        );
        // Common HTTP-client wrappers (`http.get`, `client.get`, `this.http.get`)
        // pass the URL as the first argument and often concatenate a host prefix,
        // so the literal is not adjacent to the opening parenthesis. Only an
        // explicit allowlist of client names is considered, and only the GET verb.
        let member_get = index >= 2
            && matches!(&tokens[index], Token::Identifier(method) if *method == "get")
            && matches!(tokens[index - 1], Token::Punctuation(b'.'))
            && matches!(&tokens[index - 2], Token::Identifier(client) if matches!(*client, "axios" | "http" | "client" | "api" | "request" | "service"));
        let candidate: Option<String> = if member_get {
            member_get_route(&tokens[index..])
        } else {
            match tail {
                // Default fetch is GET only when no options argument is supplied.
                [
                    Token::Identifier(name),
                    Token::Punctuation(b'('),
                    Token::Literal(path),
                    Token::Punctuation(b')'),
                    ..,
                ] if *name == "fetch" && direct_fetch => Some(path.to_string()),
                // A single literal method field cannot hide a later method override,
                // spread, getter, or body. All other option shapes stay unassessed.
                [
                    Token::Identifier(name),
                    Token::Punctuation(b'('),
                    Token::Literal(path),
                    Token::Punctuation(b','),
                    Token::Punctuation(b'{'),
                    Token::Identifier("method"),
                    Token::Punctuation(b':'),
                    Token::Literal(verb),
                    Token::Punctuation(b'}'),
                    Token::Punctuation(b')'),
                    ..,
                ] if *name == "fetch" && direct_fetch && verb.eq_ignore_ascii_case("GET") => {
                    Some(path.to_string())
                }
                [
                    Token::Identifier(client),
                    Token::Punctuation(b'.'),
                    Token::Identifier(method),
                    Token::Punctuation(b'('),
                    Token::Literal(path),
                    Token::Punctuation(b')' | b','),
                    ..,
                ] if *client == "axios" && *method == "get" => Some(path.to_string()),
                [
                    Token::Punctuation(b'.'),
                    Token::Identifier(method),
                    Token::Punctuation(b'('),
                    Token::Literal(verb),
                    Token::Punctuation(b','),
                    Token::Literal(path),
                    Token::Punctuation(b')' | b','),
                    ..,
                ] if *method == "open" && verb.eq_ignore_ascii_case("GET") => {
                    Some(path.to_string())
                }
                _ => None,
            }
        };
        let Some(path) = candidate else {
            continue;
        };
        // Relative calls depend on document/base URL and cannot be resolved from
        // a shared bundle's URL. Keep only explicit root-relative or HTTP URLs.
        if !(path.starts_with('/') || path.starts_with("http://") || path.starts_with("https://")) {
            continue;
        }
        if routes.len() == MAX_ROUTES && !routes.contains(&path) {
            limited = true;
            continue;
        }
        routes.insert(path);
    }
    for path in template_get_routes(source) {
        if routes.len() == MAX_ROUTES && !routes.contains(&path) {
            limited = true;
            continue;
        }
        routes.insert(path);
    }
    Extraction {
        routes: routes.into_iter().collect(),
        limited,
    }
}

/// Extract a GET route from one member call whose verb token starts the slice.
///
/// The first argument is scanned up to its matching parenthesis, and the last
/// root-relative or absolute literal is taken as the route, so host prefixes and
/// concatenation are ignored. Parameter names declared in an options object
/// (`{ params: { q: value } }`) are appended as empty-valued query names, which
/// lets the crawler inventory the input without sending a bundled value.
fn member_get_route(tokens: &[Token<'_>]) -> Option<String> {
    let open = tokens
        .iter()
        .position(|token| matches!(token, Token::Punctuation(b'(')))?;
    let mut close = None;
    let mut depth = 0usize;
    for (offset, token) in tokens.iter().enumerate().skip(open) {
        match token {
            Token::Punctuation(b'(' | b'[' | b'{') => depth += 1,
            Token::Punctuation(b')' | b']' | b'}') => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    close = Some(offset);
                    break;
                }
            }
            _ => {}
        }
    }
    let close = close?;
    // Split the argument list at top-level commas.
    let mut arguments: Vec<&[Token<'_>]> = Vec::new();
    let mut depth = 0usize;
    let mut start = open + 1;
    for offset in open + 1..close {
        match &tokens[offset] {
            Token::Punctuation(b'(' | b'[' | b'{') => depth += 1,
            Token::Punctuation(b')' | b']' | b'}') => depth = depth.saturating_sub(1),
            Token::Punctuation(b',') if depth == 0 => {
                arguments.push(&tokens[start..offset]);
                start = offset + 1;
            }
            _ => {}
        }
    }
    arguments.push(&tokens[start..close]);
    // Only a literal that ends the first argument is a fixed route. Anything
    // appended after it (`'/api/' + id`), or any other literal in the expression,
    // makes the URL dynamic and therefore unassessed.
    let path = arguments.first().and_then(|argument| {
        let (last, prefix) = argument.split_last()?;
        let literal = match last {
            Token::Literal(value)
                if value.starts_with('/')
                    || value.starts_with("http://")
                    || value.starts_with("https://") =>
            {
                *value
            }
            _ => return None,
        };
        // A host prefix may precede the route as an identifier chain joined by `+`.
        let mut expect_identifier = true;
        for token in prefix {
            match token {
                Token::Identifier(_) if expect_identifier => expect_identifier = false,
                Token::Punctuation(b'.') => expect_identifier = true,
                Token::Punctuation(b'+') => expect_identifier = true,
                _ => return None,
            }
        }
        Some(literal)
    })?;
    let mut params = Vec::new();
    if let Some(options) = arguments.get(1) {
        let mut index = 0usize;
        while index + 2 < options.len() {
            let is_params = matches!(&options[index], Token::Identifier(name) if *name == "params")
                && matches!(options[index + 1], Token::Punctuation(b':'))
                && matches!(options[index + 2], Token::Punctuation(b'{'));
            if !is_params {
                index += 1;
                continue;
            }
            index += 3;
            let mut depth = 0usize;
            while index < options.len() && params.len() < MAX_PARAMS {
                match &options[index] {
                    Token::Punctuation(b'(' | b'[' | b'{') => depth += 1,
                    Token::Punctuation(b'}' | b']' | b')') => {
                        if depth == 0 {
                            break;
                        }
                        depth -= 1;
                    }
                    Token::Identifier(name)
                        if depth == 0
                            && valid_param(name)
                            && matches!(options.get(index + 1), Some(Token::Punctuation(b':'))) =>
                    {
                        if !params.contains(name) {
                            params.push(*name);
                        }
                    }
                    _ => {}
                }
                index += 1;
            }
            break;
        }
    }
    if params.is_empty() {
        Some(path.to_string())
    } else {
        let query = params
            .iter()
            .map(|name| format!("{name}="))
            .collect::<Vec<_>>()
            .join("&");
        Some(format!("{path}?{query}"))
    }
}
/// Backtick templates that interpolate a host or value are not tokenised as
/// literals, yet SPA bundles routinely build API routes that way:
/// `` `${this.hostServer}/rest/products/search?q=${t}` ``. This pass reads only
/// the static fragments of a template that is the first argument of an
/// allowlisted `.get(` call, keeps the first fragment that is a root-relative or
/// absolute route, and retains static `?name=` query names. Interpolated values
/// are never reconstructed and no code is executed.
fn template_get_routes(source: &[u8]) -> Vec<String> {
    let mut routes = Vec::new();
    let mut at = 0usize;
    while at + 5 < source.len() {
        let window = &source[at..];
        let Some(offset) = window.windows(5).position(|w| w == b".get(") else {
            break;
        };
        let call = at + offset;
        at = call + 5;
        if !allowlisted_client_before(source, call) {
            continue;
        }
        let mut cursor = at;
        while cursor < source.len() && source[cursor].is_ascii_whitespace() {
            cursor += 1;
        }
        if source.get(cursor) != Some(&b'`') {
            continue;
        }
        let (segments, next) = template_segments(source, cursor);
        at = next;
        let Some(path) = segments.iter().find(|segment| {
            segment.starts_with('/')
                || segment.starts_with("http://")
                || segment.starts_with("https://")
        }) else {
            continue;
        };
        let path = path.split(['#', ' ']).next().unwrap_or(path);
        let (route, query) = path.split_once('?').unwrap_or((path, ""));
        let mut names = Vec::new();
        for pair in query.split('&') {
            let name = pair.split('=').next().unwrap_or("");
            if valid_param(name) && !names.contains(&name) && names.len() < MAX_PARAMS {
                names.push(name);
            }
        }
        let route = if names.is_empty() {
            route.to_string()
        } else {
            format!(
                "{route}?{}",
                names
                    .iter()
                    .map(|name| format!("{name}="))
                    .collect::<Vec<_>>()
                    .join("&")
            )
        };
        if !routes.contains(&route) && routes.len() < MAX_ROUTES {
            routes.push(route);
        }
    }
    routes
}

/// The identifier chain immediately before `.get(` must name a known HTTP client.
fn allowlisted_client_before(source: &[u8], call: usize) -> bool {
    let mut end = call;
    while end > 0 && (source[end - 1].is_ascii_whitespace()) {
        end -= 1;
    }
    let mut start = end;
    while start > 0 && (identifier(source[start - 1]) || source[start - 1] == b'.') {
        start -= 1;
    }
    let chain = std::str::from_utf8(&source[start..end]).unwrap_or("");
    let last = chain.rsplit('.').next().unwrap_or("");
    matches!(
        last,
        "axios" | "http" | "client" | "api" | "request" | "service"
    )
}

/// Split a backtick template into static segments, skipping `${...}` bodies.
/// Returns the segments and the byte offset just after the closing backtick.
fn template_segments(source: &[u8], open: usize) -> (Vec<String>, usize) {
    let mut segments = Vec::new();
    let mut current = Vec::new();
    let mut at = open + 1;
    let mut budget = 4096usize;
    while at < source.len() && budget > 0 {
        match source[at] {
            b'`' => {
                segments.push(String::from_utf8_lossy(&current).into_owned());
                return (segments, at + 1);
            }
            b'\\' => {
                if let Some(byte) = source.get(at + 1) {
                    current.push(*byte);
                    at += 2;
                    budget = budget.saturating_sub(2);
                    continue;
                }
                break;
            }
            b'$' if source.get(at + 1) == Some(&b'{') => {
                segments.push(String::from_utf8_lossy(&current).into_owned());
                current.clear();
                let mut depth = 1usize;
                at += 2;
                budget = budget.saturating_sub(2);
                while at < source.len() && depth > 0 && budget > 0 {
                    match source[at] {
                        b'{' => depth += 1,
                        b'}' => depth -= 1,
                        _ => {}
                    }
                    at += 1;
                    budget = budget.saturating_sub(1);
                }
                continue;
            }
            byte => {
                current.push(byte);
                at += 1;
                budget = budget.saturating_sub(1);
            }
        }
    }
    (segments, at)
}

fn valid_param(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn interpolated_backtick_templates_yield_static_routes_and_param_names() {
        let source = br#"
            search(t){return this.http.get(`${this.hostServer}/rest/products/search?q=${t}`)}
            http.get(`${this.hostServer}/rest/languages`);
            axios.get(`https://api.example.invalid/v1/items?token=${t}`);
            http.get(`/relative/${id}/x`);
            map.get(`${base}/not-http`);
            http.get(`/plain`);
        "#;
        let result = extract(source);
        assert!(!result.limited);
        // Absolute URLs stay candidates; the crawler's same-origin scope gate
        // decides whether they are ever requested.
        assert_eq!(
            result.routes,
            vec![
                "/plain",
                "/relative/",
                "/rest/languages",
                "/rest/products/search?q=",
                "https://api.example.invalid/v1/items?token=",
            ]
        );
    }

    #[test]
    fn literal_get_calls_are_candidates_without_executing_code() {
        let result=extract(br#"fetch('/api/search?q=apple'); axios.get('/api/items'); xhr.open('GET','/api/users',true); fetch('/api/search?q=apple');"#);
        assert_eq!(
            result.routes,
            vec!["/api/items", "/api/search?q=apple", "/api/users"]
        );
        assert!(!result.limited);
    }
    #[test]
    fn http_client_member_gets_with_host_prefix_and_params_are_inventory() {
        let source = br#"
            this.http.get(this.hostServer + `/rest/products/search`, { params: { q: query } });
            http.get('/api/Feedbacks');
            http.get('/api/Items', { params: { a: 1, b: 2, c: nested({ d: 3 }) } });
            service.get('/api/svc/' + id);
            map.get('/not-a-request');
            http.post('/write');
            http.get(`/dynamic/${id}`);
        "#;
        let result = extract(source);
        assert!(!result.limited);
        assert_eq!(
            result.routes,
            vec![
                "/api/Feedbacks",
                "/api/Items?a=&b=&c=",
                "/dynamic/",
                "/rest/products/search?q=",
            ]
        );
    }

    #[test]
    fn explicit_literal_get_options_are_narrowly_recognized() {
        let source = br#"fetch('/api/explicit', { method: 'GET' });
            fetch('/api/lowercase', { method: 'get' });
            fetch('/write', {method:'POST'}); fetch('/dynamic', {method: method});
            fetch('/duplicate', {method:'GET', method:'POST'});
            fetch('/spread', {method:'GET', ...options});
            fetch('/body', {method:'GET', body:'data'});
            custom.fetch('/member'); custom.fetch('/member-options', {method:'GET'});
            new fetch('/construct');"#;
        let result = extract(source);
        assert!(!result.limited);
        assert_eq!(result.routes, vec!["/api/explicit", "/api/lowercase"]);
    }
    #[test]
    fn comments_regex_strings_dynamic_calls_and_mutations_are_not_get_candidates() {
        let result=extract(br#"// fetch('/comment')
        /* axios.get('/comment2') */ const r=/fetch\('regexp'\)/;
        const s="fetch('/quoted')"; fetch('/concat'+id); fetch(`/api/${id}`); fetch('/write',{method:'POST'});
        axios.post('/write2'); xhr.open('POST','/write3'); xhr.open(method,'/dynamic-method'); xhr.open('GET','/concat-xhr'+id); axios.get('/concat-axios'+id); fetch('relative'); fetch('/escaped\x2fpath');"#);
        assert!(result.routes.is_empty(), "{:?}", result.routes);
    }
    #[test]
    fn lexically_incomplete_or_unbalanced_code_is_unassessed() {
        for source in [
            "fetch('/valid'); /* truncated",
            "fetch('/valid'); const x='truncated",
            "fetch('/valid'); const pattern=/truncated",
            "fetch('/valid'); {",
            "fetch('/valid'); )",
        ] {
            let result = extract(source.as_bytes());
            assert!(result.routes.is_empty());
            assert!(result.limited);
        }
    }
    #[test]
    fn arithmetic_division_keeps_real_calls_and_control_regex_bodies_stay_opaque() {
        let source = br#"const half=100/2; const ratio=total/count; const scaled=(left+right)/2;
            const value=table[0]/4; const text='value'/2;
            if (ready) /fetch('fake-if')/.test(text);
            while ((ready)) /axios.get('fake-while')/.test(text);
            for (;;) /xhr.open('GET','fake-for')/.test(text);
            if /* note */ (ready) /fetch('fake-comment-control')/.test(text);
            function check(){return /fetch('fake-return')/;}
            outer: while (ready) { break outer
            /fetch('fake-after-break-label')/.test(text); }
            outer2: while (ready) { continue outer2
            /fetch('fake-after-continue-label')/.test(text); }
            fetch('/api/arithmetic?q=1');"#;
        let result = extract(source);
        assert!(!result.limited);
        assert_eq!(result.routes, vec!["/api/arithmetic?q=1"]);
    }
    #[test]
    fn division_does_not_change_ambiguous_or_unterminated_regex_handling() {
        for source in [
            "if (ready) /fetch('/fake')",
            "for (;;) /fetch('/fake')",
            "if (ready) /fetch('/fake')/; const truncated=/[",
            "function check(){return /fetch('/fake')/;} /* truncated",
        ] {
            let result = extract(source.as_bytes());
            assert!(result.limited);
            assert!(result.routes.is_empty());
        }
    }
    #[test]
    fn source_token_and_candidate_budgets_are_explicit() {
        assert!(extract(&vec![b'x'; MAX_SOURCE_BYTES + 1]).limited);
        assert!(extract(&vec![b';'; MAX_TOKENS + 1]).limited);
        let source = (0..MAX_ROUTES + 5)
            .map(|i| format!("fetch('/api/{i}');"))
            .collect::<String>();
        let result = extract(source.as_bytes());
        assert!(result.limited);
        assert_eq!(result.routes.len(), MAX_ROUTES);
    }
}

#[cfg(test)]
mod engine_tests {
    use crate::web_scanner::{
        frontier::Kind,
        m2_tests::{Reply, Site, config, html, text},
    };
    fn javascript(body: &str) -> Reply {
        Reply {
            status: 200,
            headers: "Content-Type: application/javascript\r\n".into(),
            body: body.into(),
        }
    }
    #[test]
    fn static_bundle_routes_obey_scope_method_mutation_and_query_gates() {
        let site = Site::new(|path, _| match path {
            "/" => html(
                "<script src='/app.js'></script><script src='http://foreign.invalid/app.js'></script>",
            ),
            "/app.js" => javascript(
                "fetch('/api/search?q=apple'); axios.get('/api/items'); fetch('/api/explicit',{method:'GET'}); custom.fetch('/api/member'); fetch('/api/write',{method:'POST'}); xhr.open('POST','/api/write2'); fetch('/api/delete?id=1'); fetch('http://foreign.invalid/api'); /* fetch('/comment'); */ fetch('/dynamic'+id);",
            ),
            _ => text("fixture"),
        });
        let mut settings = config();
        settings.discover_robots = false;
        settings.discover_sitemap = false;
        settings.soft404_checks = false;
        settings.max_depth = 3;
        settings.max_query_variants = 2;
        let report = site.run("/", &settings);
        report.validate().unwrap();
        assert!(
            report
                .pages
                .iter()
                .any(|page| page.kind == Kind::Asset && page.path == "/app.js")
        );
        assert!(
            report
                .surfaces
                .iter()
                .any(|surface| surface.source == "javascript"
                    && surface.path == "/api/search"
                    && surface.inputs.contains(&"q".into()))
        );
        let paths = site.finish();
        assert!(
            paths.iter().any(|path| path == "/api/search?q=apple"),
            "{paths:?}"
        );
        assert!(paths.iter().any(|path| path == "/api/items"));
        assert!(paths.iter().any(|path| path == "/api/explicit"));
        assert!(
            !paths.iter().any(|path| [
                "write", "delete", "foreign", "comment", "dynamic", "member"
            ]
            .iter()
            .any(|word| path.contains(word))),
            "{paths:?}"
        );
    }
    #[test]
    fn javascript_query_candidates_reach_native_verification_without_false_vulnerability_claims() {
        use crate::web_scanner::verification::{Confidence, Outcome};
        for reflect_test in [false, true] {
            let site = Site::new(move |path, _| {
                if path == "/" {
                    return html("<script src='/app.js'></script>");
                }
                if path == "/app.js" {
                    return javascript("fetch('/api/search?q=apple');");
                }
                let value = path.split_once("?q=").map(|(_, value)| value).unwrap_or("");
                if reflect_test && value.starts_with("cumo-t-") {
                    text(&format!("{{\"query\":\"{value}\"}}"))
                } else {
                    text("{\"query\":\"stable-control\"}")
                }
            });
            let mut settings = config();
            settings.discover_robots = false;
            settings.discover_sitemap = false;
            settings.soft404_checks = false;
            settings.max_depth = 3;
            settings.max_query_variants = 2;
            settings.reflection_checks = true;
            settings.max_reflection_checks = 1;
            let report = site.run("/", &settings);
            report.validate().unwrap();
            let verification = report.verification.as_ref().unwrap();
            assert_eq!(verification.candidates, 1);
            assert_eq!(verification.evaluated, 1);
            assert_eq!(verification.omitted, 0);
            assert_eq!(verification.rows.len(), 1);
            let row = &verification.rows[0];
            assert_eq!(row.path, "/api/search");
            assert_eq!(row.name, "q");
            assert_eq!(
                row.outcome,
                if reflect_test {
                    Outcome::Reflected
                } else {
                    Outcome::NotReflected
                }
            );
            assert_eq!(row.confidence, Confidence::Unconfirmed);
            assert_ne!(row.confidence, Confidence::Confirmed);
            let paths = site.finish();
            for prefix in ["cumo-b-", "cumo-c-", "cumo-t-"] {
                assert!(
                    paths
                        .iter()
                        .any(|path| path.starts_with(&format!("/api/search?q={prefix}"))),
                    "{paths:?}"
                );
            }
            let encoded = serde_json::to_string(&report).unwrap();
            assert!(
                !encoded.contains("cumo-b-")
                    && !encoded.contains("cumo-c-")
                    && !encoded.contains("cumo-t-")
            );
        }
    }
    #[test]
    fn script_requests_share_existing_page_and_request_budgets() {
        let site = Site::new(|path, _| {
            if path == "/" {
                html("<script src='/app.js'></script>")
            } else {
                javascript("fetch('/api/items')")
            }
        });
        let mut settings = config();
        settings.discover_robots = false;
        settings.discover_sitemap = false;
        settings.soft404_checks = false;
        settings.max_pages = 1;
        settings.max_requests = 1;
        let report = site.run("/", &settings);
        report.validate().unwrap();
        assert_eq!(report.requests, 1);
        assert_eq!(site.finish(), vec!["/"]);
        assert!(report.coverage.pending > 0);
    }
}
