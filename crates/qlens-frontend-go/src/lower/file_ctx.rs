// Breadcrumb: crates/qlens-frontend-go/src/lower/file_ctx.rs — Go file-scoped lowering context, type lookup, and declaration lowering.
//! File-scoped Go CST lowering context and declaration resolution.

use super::*;

/// File-scoped lowering context for a single Go source file.
pub(super) struct FileLowerCtx<'a> {
    pub(super) file: &'a RepoPath,
    pub(super) file_sym: Symbol,
    pub(super) src: &'a str,
    pub(super) symbols: &'a Symbols,
    pub(super) kb: Option<&'a Kb>,
    pub(super) lookup: Option<&'a dyn GoLookup>,
    pub(super) resolve_target: Option<TargetResolver>,
    pub(super) workspace: Option<GoHints<'a>>,
    pub(super) changes: Vec<(FuncIdx, evidence::Changes)>,
    pub(super) local_sigs: GoFileSignatures,
    pub(super) package_name: Option<String>,
    pub(super) imports: Vec<Import>,
    pub(super) globals: Vec<Global>,
    pub(super) functions: IndexVec<FuncIdx, Function>,
    pub(super) type_records: BTreeMap<String, TypeDecl>,
    pub(super) type_order: Vec<String>,
    pub(super) top_level_decls: Vec<Node<'a>>,
}

impl<'a> FileLowerCtx<'a> {
    /// Qualifies a bare Go type or callable name with this file's package directory (or `package`
    /// name when at repository root), leaving imported `pkg.Name` symbols and builtins untouched.
    pub(super) fn qualify_go_type_name(&self, raw_ty: &str) -> String {
        qualify_go_name(raw_ty, self.file.as_str(), self.package_name.as_deref())
    }

    /// Resolves a Go type expression against file imports and current package scope.
    pub(super) fn resolve_type_name(&self, raw: &str) -> String {
        resolve_go_type_with_imports(
            raw,
            &self.imports,
            self.file.as_str(),
            self.package_name.as_deref(),
        )
    }

    /// Resolves the element type of a Go slice/array composite literal type (`[]*pkg.Record`).
    pub(super) fn resolve_slice_elem_type(&self, raw_ty: &str) -> Option<String> {
        resolve_go_slice_elem_type(
            raw_ty,
            &self.imports,
            self.file.as_str(),
            self.package_name.as_deref(),
        )
    }

    /// Resolves the value type of a Go map composite literal type (`map[string]*pkg.Record`).
    pub(super) fn resolve_map_val_type(&self, raw_ty: &str) -> Option<String> {
        let trimmed = raw_ty.trim().strip_prefix("map[")?;
        let mut depth = 1usize;
        let mut split_at = None;
        for (idx, ch) in trimmed.char_indices() {
            match ch {
                '[' => depth += 1,
                ']' => {
                    depth -= 1;
                    if depth == 0 {
                        split_at = Some(idx + 1);
                        break;
                    }
                }
                _ => {}
            }
        }
        let val_raw = &trimmed[split_at?..];
        let resolved = self.resolve_type_name(val_raw);
        is_non_trivial_go_type(&resolved).then_some(resolved)
    }

    /// Aliases take precedence over embedded types, which follow declaration order.
    pub(super) fn inherited_types(&self, owner: &str) -> impl DoubleEndedIterator<Item = &str> {
        self.local_sigs
            .type_aliases
            .get(owner)
            .into_iter()
            .chain(
                self.local_sigs
                    .struct_embeds
                    .get(owner)
                    .into_iter()
                    .flatten(),
            )
            .map(String::as_str)
    }

    /// Look up a field without recursing through cyclic embedded pointer types.
    /// The second result records whether the access needs a cast.
    pub(super) fn resolve_field_type(
        &self,
        owner_ty: &str,
        field_name: &str,
    ) -> Option<(String, bool)> {
        let root = owner_ty.trim().trim_start_matches('*').trim();
        let mut pending = vec![(root, false)];
        let mut visited = BTreeSet::new();
        while let Some((owner, fallback)) = pending.pop() {
            if fallback {
                if let Some(ty) = self
                    .lookup
                    .and_then(|index| index.resolve_field_type(owner, field_name))
                {
                    return Some((ty.to_owned(), true));
                }
                continue;
            }
            if !visited.insert(owner) {
                continue;
            }
            if let Some(ty) = self
                .local_sigs
                .struct_fields
                .get(&(owner.to_owned(), field_name.to_owned()))
            {
                return Some((ty.clone(), owner != root));
            }
            if let Some(field) = self
                .type_records
                .get(owner)
                .and_then(|record| record.fields.iter().find(|field| field.name == field_name))
            {
                return Some((field.ty.as_str().to_owned(), owner != root));
            }
            // Consult the provider only after exhausting this owner's local declarations.
            if self.lookup.is_some() {
                pending.push((owner, true));
            }
            pending.extend(self.inherited_types(owner).rev().map(|ty| (ty, false)));
        }
        None
    }

    /// Looks up declared return slot types for a qualified function or method callable.
    pub(super) fn resolve_fn_returns(&self, qual_callable: &str) -> Option<&[Option<String>]> {
        let clean = qual_callable.trim().trim_start_matches('*').trim();
        let slots = |name: &str| {
            self.local_sigs
                .fn_returns
                .get(name)
                .map(Vec::as_slice)
                .or_else(|| self.lookup.and_then(|index| index.resolve_fn_returns(name)))
        };
        if let Some(returns) = slots(clean) {
            return Some(returns);
        }
        let (owner, method) = clean.rsplit_once('.')?;
        let mut visited = BTreeSet::from([owner]);
        let mut pending: Vec<_> = self.inherited_types(owner).rev().collect();
        while let Some(ty) = pending.pop() {
            if !visited.insert(ty) {
                continue;
            }
            if let Some(returns) = slots(&format!("{ty}.{method}")) {
                return Some(returns);
            }
            pending.extend(self.inherited_types(ty).rev());
        }
        None
    }

    /// Looks up the resolved type of a package-level Go variable across same-file and workspace globals.
    pub(super) fn resolve_global_type(&self, qual_symbol: &str) -> Option<&str> {
        let clean = qual_symbol.trim();
        if let Some(ty) = self.local_sigs.global_types.get(clean) {
            return Some(ty.as_str());
        }
        let pkg_qualified = self.qualify_go_type_name(clean);
        if pkg_qualified != clean {
            if let Some(ty) = self.local_sigs.global_types.get(&pkg_qualified) {
                return Some(ty.as_str());
            }
        }
        self.lookup.and_then(|wi| {
            wi.resolve_global_type(clean).or_else(|| {
                (pkg_qualified != clean)
                    .then(|| wi.resolve_global_type(&pkg_qualified))
                    .flatten()
            })
        })
    }

    /// Lowers a top-level tree-sitter CST node in a Go source file.
    pub(super) fn lower_node(&mut self, node: Node<'a>) -> Result<(), FrontendError> {
        match node.kind() {
            "source_file" => {
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    self.lower_node(child)?;
                }
            }
            "type_declaration" => {
                self.lower_type_decl(node);
            }
            "function_declaration" => {
                self.lower_function(node)?;
            }
            "method_declaration" => {
                self.lower_method(node)?;
            }
            "var_declaration" | "const_declaration" => {
                self.extract_package_globals(node);
                self.top_level_decls.push(node);
            }
            _ => {}
        }
        Ok(())
    }

    /// Lowers a Go `type_declaration` node to extract [`TypeDecl`] records and embedded supertypes.
    pub(super) fn lower_type_decl(&mut self, node: Node<'_>) {
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            if child.kind() == "type_spec" {
                self.extract_type_spec(child);
            }
        }
    }

    /// Extracts a [`TypeDecl`] from a `type_spec` node, including embedded supertypes and fields.
    pub(super) fn extract_type_spec(&mut self, spec: Node<'_>) {
        let Some(name_node) = spec.child_by_field_name("name") else {
            return;
        };
        let type_name = self.src[name_node.byte_range()].trim();
        if type_name.is_empty() {
            return;
        }
        let qual_type_name = self.qualify_go_type_name(type_name);
        let mut supertypes = Vec::new();
        let mut supertypes_resolved = true;
        let mut fields: Vec<TypeField> = Vec::new();

        if let Some(ty_node) = spec.child_by_field_name("type") {
            match ty_node.kind() {
                "struct_type" => {
                    let mut scur = ty_node.walk();
                    for child in ty_node.named_children(&mut scur) {
                        if child.kind() != "field_declaration_list" {
                            continue;
                        }
                        let mut fcur = child.walk();
                        for field in child.named_children(&mut fcur) {
                            if field.kind() != "field_declaration" {
                                continue;
                            }
                            if field.child_by_field_name("name").is_none() {
                                if let Some(emb_ty) = field.child_by_field_name("type") {
                                    let raw_emb = self.src[emb_ty.byte_range()].trim();
                                    let (mut tref, resolved) = self.resolve_supertype_ref(raw_emb);
                                    if resolved && !tref.as_str().contains('.') {
                                        tref =
                                            TypeRef::new(self.qualify_go_type_name(tref.as_str()));
                                    }
                                    supertypes.push(tref);
                                    if !resolved {
                                        supertypes_resolved = false;
                                    }
                                }
                            } else if let Some(ty_n) = field.child_by_field_name("type") {
                                let raw_ftype = extract_go_field_type(ty_n, self.src);
                                let ftype = self.resolve_type_name(&raw_ftype);
                                if ftype.is_empty() {
                                    continue;
                                }
                                let mut ncur = field.walk();
                                for nchild in field.named_children(&mut ncur) {
                                    if nchild.kind() == "field_identifier" {
                                        let fname = self.src[nchild.byte_range()].trim();
                                        if !fname.is_empty()
                                            && fname != "_"
                                            && !fields.iter().any(|f| f.name == fname)
                                        {
                                            fields.push(TypeField {
                                                name: fname.to_owned(),
                                                ty: TypeRef::new(ftype.clone()),
                                                is_private: false,
                                            });
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                "interface_type" => {
                    let mut icur = ty_node.walk();
                    for child in ty_node.named_children(&mut icur) {
                        if matches!(
                            child.kind(),
                            "type_elem" | "type_identifier" | "qualified_type"
                        ) {
                            let raw_emb = self.src[child.byte_range()].trim();
                            if !raw_emb.is_empty() {
                                let (mut tref, resolved) = self.resolve_supertype_ref(raw_emb);
                                if resolved && !tref.as_str().contains('.') {
                                    tref = TypeRef::new(self.qualify_go_type_name(tref.as_str()));
                                }
                                supertypes.push(tref);
                                if !resolved {
                                    supertypes_resolved = false;
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        let span = ts_node_span(spec, self.file_sym);
        let entry = self.ensure_type_decl(&qual_type_name, span);
        for st in supertypes {
            if !entry.supertypes.contains(&st) {
                entry.supertypes.push(st);
            }
        }
        for tf in fields {
            if !entry.fields.iter().any(|existing| existing.name == tf.name) {
                entry.fields.push(tf);
            }
        }
        if !supertypes_resolved {
            entry.supertypes_resolved = false;
        }
    }

    /// Returns a mutable reference to the [`TypeDecl`] for `type_name`, inserting one if needed.
    pub(super) fn ensure_type_decl(&mut self, type_name: &str, span: Span) -> &mut TypeDecl {
        if !self.type_records.contains_key(type_name) {
            self.type_order.push(type_name.to_owned());
            self.type_records.insert(
                type_name.to_owned(),
                TypeDecl {
                    name: TypeRef::new(type_name),
                    supertypes: Vec::new(),
                    supertypes_resolved: true,
                    methods: Vec::new(),
                    fields: Vec::new(),
                    span,
                },
            );
        }
        self.type_records.get_mut(type_name).expect("just inserted")
    }

    /// Resolves an embedded Go type reference against file imports.
    pub(super) fn resolve_supertype_ref(&self, raw: &str) -> (TypeRef, bool) {
        let stripped = raw
            .trim()
            .trim_start_matches('*')
            .split('[')
            .next()
            .unwrap_or(raw)
            .trim();
        if let Some((pkg, member)) = stripped.split_once('.') {
            for imp in &self.imports {
                if imp.is_wildcard {
                    continue;
                }
                let imp_path = imp.path.as_str();
                let local_pkg = imp
                    .alias
                    .as_deref()
                    .unwrap_or_else(|| imp_path.rsplit('/').next().unwrap_or(imp_path));
                if local_pkg == pkg {
                    return (TypeRef::new(format!("{imp_path}.{member}")), true);
                }
            }
            return (TypeRef::new(stripped), false);
        }
        let has_wildcard = self.imports.iter().any(|i| i.is_wildcard);
        (TypeRef::new(stripped), !has_wildcard)
    }

    /// Resolves a composite literal type expression (`pkg.Record` -> `pkg.Record` when imported),
    /// qualifying package-local struct names with [`Self::qualify_go_type_name`].
    pub(super) fn resolve_composite_type(&self, raw: &str) -> String {
        self.resolve_type_name(raw)
    }

    /// Extracts package-level `const` or `var` declarations (including PEM private key strings and literal constants)
    /// into `globals`.
    pub(super) fn extract_package_globals(&mut self, decl: Node<'_>) {
        let is_const = decl.kind() == "const_declaration";
        let mut cursor = decl.walk();
        for child in decl.named_children(&mut cursor) {
            if matches!(child.kind(), "const_spec" | "var_spec") {
                self.extract_global_spec(child, is_const);
            } else if matches!(child.kind(), "const_spec_list" | "var_spec_list") {
                let mut list_cur = child.walk();
                for spec in child.named_children(&mut list_cur) {
                    if matches!(spec.kind(), "const_spec" | "var_spec") {
                        self.extract_global_spec(spec, is_const);
                    }
                }
            }
        }
    }

    /// Inspects a single `const_spec` or `var_spec` for a literal or constant numeric slice/array initializer.
    pub(super) fn extract_global_spec(&mut self, spec: Node<'_>, is_const: bool) {
        let Some(name_node) = spec.child_by_field_name("name") else {
            return;
        };
        let name = self.src[name_node.byte_range()].trim();
        if name.is_empty() || name == "_" {
            return;
        }
        let Some(val_node) = spec.child_by_field_name("value") else {
            return;
        };
        let first_expr = if val_node.kind() == "expression_list" {
            val_node.named_child(0).unwrap_or(val_node)
        } else {
            val_node
        };
        if first_expr.kind() == "composite_literal" {
            if let Some((raw_type, bytes)) = eval_go_const_numeric_composite(first_expr, self.src) {
                self.globals.push(Global {
                    name: SymbolPath::new(name),
                    ty: Some(TypeRef::new(raw_type)),
                    value: Some(Literal::Bytes(bytes)),
                    is_const: true,
                    span: ts_node_span(spec, self.file_sym),
                });
                return;
            }
        }
        if is_const {
            match first_expr.kind() {
                "interpreted_string_literal" | "raw_string_literal" => {
                    let s = self.src[first_expr.byte_range()]
                        .trim()
                        .trim_matches(['"', '`']);
                    self.globals.push(Global {
                        name: SymbolPath::new(name),
                        ty: None,
                        value: Some(Literal::Str(s.to_owned())),
                        is_const: true,
                        span: ts_node_span(spec, self.file_sym),
                    });
                }
                "int_literal" => {
                    let raw = self.src[first_expr.byte_range()].trim();
                    if let Some(n) = parse_int_literal(raw, IntSyntax::Go) {
                        self.globals.push(Global {
                            name: SymbolPath::new(name),
                            ty: None,
                            value: Some(Literal::Int(n)),
                            is_const: true,
                            span: ts_node_span(spec, self.file_sym),
                        });
                    }
                }
                _ => {}
            }
        }
    }

    /// Looks up slot 0 return type for a modeled Go non-factory symbol when the target KB type
    /// declares methods on that type model.
    pub(super) fn resolve_kb_return_slots(
        kb: Option<&Kb>,
        symbol: &str,
    ) -> Option<Vec<Option<String>>> {
        let kb = kb?;
        for entry in kb.models_for_symbol(&SymbolPath::new(symbol), None) {
            if entry.library.ecosystem == ModelLanguage::Go
                && entry.lifecycle != Some(qlens_kb::CallLifecycle::Factory)
            {
                if let Some(ret) = entry.returns.as_deref().filter(|r| {
                    is_non_trivial_go_type(r)
                        && kb.type_models(r).into_iter().any(|(m, tm)| {
                            m.library.ecosystem == ModelLanguage::Go && !tm.methods.is_empty()
                        })
                }) {
                    return Some(vec![Some(ret.to_owned())]);
                }
            }
        }
        None
    }

    /// Resolves a package-qualified selector `pkg.Member` against explicit or implicit imports,
    /// returning `(resolved_symbol, Some(import_path))` when `pkg` matches a file import.
    pub(super) fn resolve_package_selector(&self, selector: &str) -> (String, Option<&str>) {
        if let Some((pkg, member)) = selector.split_once('.') {
            if !member.contains('.') {
                if let Some(import) = self
                    .imports
                    .iter()
                    .find(|i| go_import_matches_local_pkg(i, pkg))
                {
                    let path = import.path.as_str();
                    return (format!("{path}.{member}"), Some(path));
                }
            }
        }
        (selector.to_owned(), None)
    }

    /// Extracts formal parameters `(name, type_ref, span)` from a Go `parameter_list` node.
    pub(super) fn extract_parameter_list(
        &self,
        params_node: Node<'_>,
    ) -> Vec<(String, Option<TypeRef>, Span)> {
        let mut out = Vec::new();
        let mut cursor = params_node.walk();
        for child in params_node.named_children(&mut cursor) {
            if !matches!(
                child.kind(),
                "parameter_declaration" | "variadic_parameter_declaration"
            ) {
                continue;
            }
            let pspan = ts_node_span(child, self.file_sym);
            let ty_node = child.child_by_field_name("type");
            let ty_ref = ty_node
                .map(|tn| {
                    let raw = extract_go_field_type(tn, self.src);
                    if let Some(elem) = resolve_go_slice_elem_type(
                        &raw,
                        &self.imports,
                        self.file.as_str(),
                        self.package_name.as_deref(),
                    ) {
                        format!("[]{elem}")
                    } else {
                        self.resolve_type_name(&raw)
                    }
                })
                .filter(|s| !s.is_empty())
                .map(TypeRef::new);
            let ty_range = ty_node.map(|tn| tn.byte_range());

            let mut names = Vec::new();
            let mut pcur = child.walk();
            for pchild in child.named_children(&mut pcur) {
                if pchild.kind() == "identifier"
                    && ty_range
                        .as_ref()
                        .is_none_or(|tr| pchild.start_byte() < tr.start)
                {
                    let pname = self.src[pchild.byte_range()].trim();
                    if !pname.is_empty() {
                        names.push((pname.to_owned(), ts_node_span(pchild, self.file_sym)));
                    }
                }
            }

            if names.is_empty() {
                out.push(("_".to_owned(), ty_ref, pspan));
            } else {
                for (pname, nspan) in names {
                    out.push((pname, ty_ref.clone(), nspan));
                }
            }
        }
        out
    }

    /// Extracts `(receiver_var_name, base_type_name, span)` from a `method_declaration`'s `receiver` `parameter_list`.
    pub(super) fn extract_method_receiver(
        &self,
        recv_list: Node<'_>,
    ) -> Option<(Option<String>, String, Span)> {
        let mut cur = recv_list.walk();
        let param = recv_list
            .named_children(&mut cur)
            .find(|c| c.kind() == "parameter_declaration")?;
        let span = ts_node_span(param, self.file_sym);
        let ty_node = param.child_by_field_name("type")?;
        let raw_ty = self.src[ty_node.byte_range()].trim();
        let base_ty = raw_ty
            .trim_start_matches('*')
            .split('[')
            .next()
            .unwrap_or(raw_ty)
            .trim()
            .to_owned();
        if base_ty.is_empty() {
            return None;
        }
        let recv_name = param
            .child_by_field_name("name")
            .map(|n| self.src[n.byte_range()].trim().to_owned())
            .filter(|s| !s.is_empty() && s != "_");
        Some((recv_name, base_ty, span))
    }

    /// Lowers a top-level Go `function_declaration`.
    pub(super) fn lower_function(&mut self, node: Node<'a>) -> Result<(), FrontendError> {
        let name_node = node
            .child_by_field_name("name")
            .ok_or_else(|| FrontendError::Parse {
                file: self.file.as_str().to_owned(),
                reason: "function missing name".to_owned(),
            })?;
        let name = self.src[name_node.byte_range()].trim();
        let Some(body) = node.child_by_field_name("body") else {
            return Ok(());
        };
        let formal_params = node
            .child_by_field_name("parameters")
            .map(|p| self.extract_parameter_list(p))
            .unwrap_or_default();
        let result = node.child_by_field_name("result");

        let mut cursor = body.walk();
        let stmts: Vec<Node<'a>> = body.named_children(&mut cursor).collect();
        let func = self.lower_stmt_list(
            name,
            ts_node_span(node, self.file_sym),
            None,
            &formal_params,
            result,
            &stmts,
        )?;
        self.functions.push(func);
        Ok(())
    }

    /// Lowers a Go `method_declaration` and records the method on its receiver's [`TypeDecl`].
    pub(super) fn lower_method(&mut self, node: Node<'a>) -> Result<(), FrontendError> {
        let name_node = node
            .child_by_field_name("name")
            .ok_or_else(|| FrontendError::Parse {
                file: self.file.as_str().to_owned(),
                reason: "method missing name".to_owned(),
            })?;
        let bare_name = self.src[name_node.byte_range()].trim().to_owned();
        let Some(body) = node.child_by_field_name("body") else {
            return Ok(());
        };
        let mut recv_cur = node.walk();
        let recv_node = node
            .named_children(&mut recv_cur)
            .take_while(|child| child.end_byte() <= name_node.start_byte())
            .find(|child| child.kind() == "parameter_list");
        let recv_info = recv_node.and_then(|r| self.extract_method_receiver(r));
        let formal_params = node
            .child_by_field_name("parameters")
            .map(|p| self.extract_parameter_list(p))
            .unwrap_or_default();
        let result = node.child_by_field_name("result");

        let mut cursor = body.walk();
        let stmts: Vec<Node<'a>> = body.named_children(&mut cursor).collect();
        let span = ts_node_span(node, self.file_sym);
        let qual_recv = recv_info
            .as_ref()
            .map(|(_, recv_ty, _)| self.qualify_go_type_name(recv_ty));
        let fn_sym = match qual_recv.as_deref() {
            Some(owner) => format!("{owner}#{bare_name}"),
            None => bare_name.clone(),
        };
        let func = self.lower_stmt_list(
            &fn_sym,
            span,
            recv_info.as_ref(),
            &formal_params,
            result,
            &stmts,
        )?;
        let fidx = self.functions.push(func);

        if let Some(owner) = qual_recv {
            let td = self.ensure_type_decl(&owner, span);
            td.methods.push(TypeMethod {
                name: bare_name,
                func: fidx,
            });
        }
        Ok(())
    }

    /// Lowers a sequence of statements into a multi-block SSA `qIR` [`Function`].
    pub(super) fn lower_stmt_list(
        &mut self,
        fn_sym: &str,
        span: Span,
        recv_info: Option<&(Option<String>, String, Span)>,
        formal_params: &[(String, Option<TypeRef>, Span)],
        result: Option<Node<'a>>,
        stmts: &[Node<'a>],
    ) -> Result<Function, FrontendError> {
        let bare = fn_sym.rsplit('#').next().unwrap_or(fn_sym);
        let is_test =
            bare.starts_with("Test") || bare.starts_with("Benchmark") || bare.starts_with("Fuzz");
        let mut fn_ctx = FnLowerCtx {
            file_ctx: self,
            evidence: Evidence::default(),
            cursor: BlockCursor::with_entry(FunctionBuilder::with_symbols(
                fn_sym,
                span,
                self.symbols,
            )),
            scopes: vec![BTreeMap::new()],
            next_var_id: 0,
            loops: Vec::new(),
            switch_breaks: Vec::new(),
            break_hits: BTreeSet::new(),
            func_literal_exits: Vec::new(),
            delayed_writes: None,
            captured_before: None,
            mutable_names: None,
            addressed: BTreeSet::new(),
            string_vars: BTreeSet::new(),
            string_values: BTreeSet::new(),
            var_types: BTreeMap::new(),
            val_types: BTreeMap::new(),
            explicit_typed_values: BTreeSet::new(),
            call_return_slots: BTreeMap::new(),
        };

        if let Some((Some(ref rname), ref recv_ty, rspan)) = recv_info {
            let this_val = fn_ctx.cursor.builder.emit(Inst::This, *rspan);
            fn_ctx.explicit_typed_values.insert(this_val);
            let qual_recv = self.qualify_go_type_name(recv_ty);
            if is_non_trivial_go_type(&qual_recv) {
                fn_ctx.val_types.insert(this_val, qual_recv.clone());
            }
            let vk = fn_ctx.declare_var(rname);
            if is_non_trivial_go_type(&qual_recv) {
                fn_ctx.var_types.insert(vk, qual_recv);
            }
            fn_ctx.cursor.write_var(vk, this_val);
        }

        for (pname, pty, pspan) in formal_params {
            let pval = fn_ctx
                .cursor
                .builder
                .add_param(pname.clone(), pty.clone(), *pspan);
            fn_ctx.explicit_typed_values.insert(pval);
            let is_str = pty.as_ref().is_some_and(|t| t.as_str() == "string");
            if is_str {
                fn_ctx.string_values.insert(pval);
            }
            let resolved_pty = pty
                .as_ref()
                .map(|t| t.as_str().to_owned())
                .filter(|t| is_non_trivial_go_type(t) || is_go_typed_slice(t));
            if let Some(ref ty) = resolved_pty {
                fn_ctx.val_types.insert(pval, ty.clone());
            }
            if pname != "_" {
                let vk = fn_ctx.declare_var(pname);
                if is_str {
                    fn_ctx.string_vars.insert(vk);
                }
                if let Some(ty) = resolved_pty {
                    fn_ctx.var_types.insert(vk, ty);
                }
                fn_ctx.cursor.write_var(vk, pval);
            }
        }

        fn_ctx.declare_named_results(result);
        for &stmt in stmts {
            fn_ctx.lower_stmt(stmt)?;
        }

        let mut changes = fn_ctx.evidence.changes;
        let (mut func, remap) =
            fn_ctx
                .cursor
                .finish_with_remap()
                .map_err(|err| FrontendError::InvalidIr {
                    file: self.file.as_str().to_owned(),
                    reason: format!("function `{fn_sym}` failed qIR finish: {err}"),
                })?;
        changes.remap(&remap);
        if !changes.is_empty() {
            self.changes
                .push((FuncIdx::from(self.functions.len()), changes));
        }
        func.attrs = FuncAttrs {
            is_method: recv_info.is_some(),
            is_constructor: false,
            is_async: false,
            is_test,
            return_ty: result.map(|r| TypeRef::new(self.src[r.byte_range()].trim())),
            ..FuncAttrs::default()
        };

        Ok(func)
    }
}
