# SPDX-FileCopyrightText: 2026 Freedom Included / Daniel Joseph Barnhart Clark
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Pure-Nix minimal module system for tendcf (`nix2cf`, Stage 3 / Issue #218).
# Zero <nixpkgs> dependency, zero IFD, zero network, compatible with
# `restrict-eval = true` and tendcf's static Nix pilot subset (`nix_subset.py`).
let
  showPath = path:
    if path == [ ] then "<root>"
    else builtins.concatStringsSep "." path;

  describeList = lst:
    if builtins.all (e: builtins.isString e || builtins.isInt e || builtins.isBool e || e == null) lst then
      builtins.toJSON lst
    else
      "list (length ${builtins.toString (builtins.length lst)})";

  describeValue = v:
    if v == null then "null"
    else if builtins.isBool v then (if v then "true (bool)" else "false (bool)")
    else if builtins.isInt v then "${builtins.toString v} (int)"
    else if builtins.isString v then "\"${v}\" (string)"
    else if builtins.isList v then describeList v
    else builtins.typeOf v;

  isTagged = tag: v:
    builtins.isAttrs v
    && builtins.hasAttr "_type" v
    && v._type == tag;

  isOption = isTagged "option";
  isIf = isTagged "if";
  isOverride = isTagged "override";
  isMerge = isTagged "merge";
  isSpecial = v: isIf v || isOverride v || isMerge v;

  mkIf = condition: content: {
    _type = "if";
    inherit condition content;
  };

  mkOverride = priority: content: {
    _type = "override";
    inherit priority content;
  };

  mkDefault = mkOverride 1000;
  mkForce = mkOverride 50;

  mkMerge = contents: {
    _type = "merge";
    inherit contents;
  };

  mkOption = args:
    if !(builtins.isAttrs args) then
      builtins.throw "mkOption expects an attribute set, got ${builtins.typeOf args}"
    else
      let
        allowed = [ "type" "default" "description" "apply" ];
        bad = builtins.filter (k: !(builtins.elem k allowed)) (builtins.attrNames args);
      in
      if bad != [ ] then
        builtins.throw "mkOption received unknown attribute '${builtins.head bad}'"
      else if !(builtins.hasAttr "type" args) then
        builtins.throw "mkOption requires a 'type' attribute"
      else
        {
          _type = "option";
          type = args.type;
          hasDefault = builtins.hasAttr "default" args;
          default = if builtins.hasAttr "default" args then args.default else null;
          description = if builtins.hasAttr "description" args then args.description else "";
          hasApply = builtins.hasAttr "apply" args;
          apply = if builtins.hasAttr "apply" args then args.apply else (x: x);
        };

  # Wrap a definition value in a list of lazy boolean conditions.
  wrapConds = conds: val:
    builtins.foldl' (acc: c: mkIf c acc) val conds;

  # Discharge mkIf / mkMerge / mkOverride on a leaf option's definitions.
  discharge = priority: value:
    if isMerge value then
      (if !(builtins.isList value.contents) then
        builtins.throw "mkMerge expects a list, got ${builtins.typeOf value.contents}"
      else
        builtins.concatMap (c: discharge priority c) value.contents)
    else if isIf value then
      (if !(builtins.isBool value.condition) then
        builtins.throw "mkIf condition must be a boolean, got ${builtins.typeOf value.condition}"
      else if value.condition then
        discharge priority value.content
      else
        [ ])
    else if isOverride value then
      (if !(builtins.isInt value.priority) then
        builtins.throw "mkOverride priority must be an integer, got ${builtins.typeOf value.priority}"
      else
        discharge value.priority value.content)
    else
      [ { inherit priority value; } ];

  # Push mkIf / mkMerge / mkOverride down through an attrset namespace without
  # forcing `mkIf` conditions prematurely (preserves fixed-point `config` laziness).
  expandAttrDef = path: priority: conds: value:
    if isMerge value then
      (if !(builtins.isList value.contents) then
        builtins.throw "option '${showPath path}': mkMerge expects a list, got ${builtins.typeOf value.contents}"
      else
        builtins.concatMap (c: expandAttrDef path priority conds c) value.contents)
    else if isIf value then
      expandAttrDef path priority (conds ++ [ value.condition ]) value.content
    else if isOverride value then
      (if !(builtins.isInt value.priority) then
        builtins.throw "option '${showPath path}': mkOverride priority must be an integer, got ${builtins.typeOf value.priority}"
      else
        expandAttrDef path value.priority conds value.content)
    else if builtins.isAttrs value then
      [ { inherit priority conds; attrs = value; } ]
    else
      builtins.throw "option '${showPath path}' expects an attribute set, got ${describeValue value}";

  # Validate every condition attached to an empty attrset definition so
  # `mkIf "not-a-bool" {}` cannot silently pass.
  checkEmptyConds = expanded:
    builtins.foldl' (_: d:
      if d.attrs == { } then
        builtins.foldl' (_acc: c:
          if builtins.isBool c then true
          else builtins.throw "mkIf condition must be a boolean, got ${builtins.typeOf c}"
        ) true d.conds
      else
        true
    ) true expanded;

  isSubmoduleType = t:
    builtins.isAttrs t && builtins.hasAttr "isSubmodule" t && t.isSubmodule;

  mkScalarType = { name, description, check }: {
    inherit name description check;
    merge = path: defs:
      let
        checked = builtins.map (d:
          if check d.value then d.value
          else builtins.throw "option '${showPath path}' expects ${description}, got ${describeValue d.value}"
        ) defs;
        first = builtins.head checked;
        allEqual = builtins.all (v: v == first) checked;
      in
      if allEqual then first
      else
        let
          other = builtins.head (builtins.filter (v: v != first) checked);
        in
        builtins.throw "conflicting definitions for option '${showPath path}': ${describeValue first} vs ${describeValue other}";
  };

  hasNoDuplicates = lst:
    let
      step = acc: item:
        if acc.ok then
          if builtins.elem item acc.seen then { ok = false; seen = acc.seen; }
          else { ok = true; seen = acc.seen ++ [ item ]; }
        else
          acc;
    in
    (builtins.foldl' step { ok = true; seen = [ ]; } lst).ok;

  types = rec {
    bool = mkScalarType {
      name = "bool";
      description = "boolean";
      check = builtins.isBool;
    };

    int = mkScalarType {
      name = "int";
      description = "integer";
      check = builtins.isInt;
    };

    ints = {
      positive = mkScalarType {
        name = "positiveInt";
        description = "positive integer (>= 1)";
        check = v: builtins.isInt v && v >= 1;
      };
    };

    str = mkScalarType {
      name = "str";
      description = "string";
      check = builtins.isString;
    };

    nonEmptyStr = mkScalarType {
      name = "nonEmptyStr";
      description = "non-empty string";
      check = v: builtins.isString v && builtins.stringLength v >= 1;
    };

    strMatching = pattern: mkScalarType {
      name = "strMatching";
      description = "string matching /${pattern}/";
      check = v: builtins.isString v && builtins.match pattern v != null;
    };

    strMatchingBounded = { pattern, maxLength, description }: mkScalarType {
      name = "strMatchingBounded";
      inherit description;
      check = v:
        builtins.isString v
        && builtins.stringLength v <= maxLength
        && builtins.match pattern v != null;
    };

    strChecked = { name ? "strChecked", description, check }: mkScalarType {
      inherit name description;
      check = v: builtins.isString v && check v;
    };

    enum = values:
      let
        rendered = builtins.concatStringsSep ", " (builtins.map describeValue values);
      in
      mkScalarType {
        name = "enum";
        description = "one of [${rendered}]";
        check = v: builtins.elem v values;
      };

    nullOr = elemType: {
      name = "nullOr ${elemType.name}";
      description = "null or ${elemType.description}";
      isSubmodule = isSubmoduleType elemType;
      check = v: v == null || elemType.check v;
      merge = path: defs:
        let
          nullDefs = builtins.filter (d: d.value == null) defs;
          nonNullDefs = builtins.filter (d: d.value != null) defs;
          minPrioOf = list:
            builtins.foldl' (acc: d: if d.priority < acc then d.priority else acc)
              (builtins.head list).priority list;
        in
        if nonNullDefs == [ ] then
          null
        else if nullDefs == [ ] then
          if isSubmoduleType elemType then
            elemType.merge path nonNullDefs
          else
            let
              mp = minPrioOf nonNullDefs;
              highest = builtins.filter (d: d.priority == mp) nonNullDefs;
            in
            elemType.merge path highest
        else
          let
            minNull = minPrioOf nullDefs;
            minNonNull = minPrioOf nonNullDefs;
          in
          if minNull < minNonNull then
            null
          else if minNonNull < minNull then
            if isSubmoduleType elemType then
              elemType.merge path nonNullDefs
            else
              let
                highest = builtins.filter (d: d.priority == minNonNull) nonNullDefs;
              in
              elemType.merge path highest
          else
            builtins.throw "conflicting null and non-null definitions for option '${showPath path}'";
    };

    listOf = elemType: {
      name = "listOf ${elemType.name}";
      description = "list of ${elemType.description}";
      check = v: builtins.isList v && builtins.all elemType.check v;
      merge = path: defs:
        let
          lists = builtins.map (d:
            if builtins.isList d.value then
              builtins.map (elem: { priority = d.priority; value = elem; }) d.value
            else
              builtins.throw "option '${showPath path}' expects list of ${elemType.description}, got ${describeValue d.value}"
          ) defs;
          flat = builtins.concatLists lists;
        in
        builtins.genList (i:
          let item = builtins.elemAt flat i; in
          elemType.merge (path ++ [ "[${builtins.toString i}]" ]) [ item ]
        ) (builtins.length flat);
    };

    nonEmptyListOf = elemType:
      let base = listOf elemType; in {
        name = "nonEmptyListOf ${elemType.name}";
        description = "non-empty list of ${elemType.description}";
        check = v: base.check v && builtins.length v >= 1;
        merge = path: defs:
          let res = base.merge path defs; in
          if builtins.length res >= 1 then res
          else builtins.throw "option '${showPath path}' must be a non-empty list";
      };

    atomicListOf = elemType: {
      name = "atomicListOf ${elemType.name}";
      description = "atomic list of ${elemType.description}";
      check = v: builtins.isList v && builtins.all elemType.check v;
      merge = path: defs:
        let
          checkedLists = builtins.map (d:
            if builtins.isList d.value then
              builtins.genList (i:
                elemType.merge (path ++ [ "[${builtins.toString i}]" ]) [
                  { priority = d.priority; value = builtins.elemAt d.value i; }
                ]
              ) (builtins.length d.value)
            else
              builtins.throw "option '${showPath path}' expects list of ${elemType.description}, got ${describeValue d.value}"
          ) defs;
          first = builtins.head checkedLists;
          allEqual = builtins.all (v: v == first) checkedLists;
        in
        if allEqual then first
        else
          let
            other = builtins.head (builtins.filter (v: v != first) checkedLists);
          in
          builtins.throw "conflicting definitions for option '${showPath path}': ${describeValue first} vs ${describeValue other}";
    };

    nonEmptyAtomicListOf = elemType:
      let base = atomicListOf elemType; in {
        name = "nonEmptyAtomicListOf ${elemType.name}";
        description = "non-empty atomic list of ${elemType.description}";
        check = v: base.check v && builtins.length v >= 1;
        merge = path: defs:
          let
            nonEmptyDefs = builtins.map (d:
              if !(builtins.isList d.value) then
                builtins.throw "option '${showPath path}' expects non-empty list of ${elemType.description}, got ${describeValue d.value}"
              else if builtins.length d.value < 1 then
                builtins.throw "option '${showPath path}' must be a non-empty list"
              else
                d
            ) defs;
          in
          base.merge path nonEmptyDefs;
      };

    nonEmptyArgv = nonEmptyAtomicListOf str;

    uniqueListOf = elemType:
      let base = listOf elemType; in {
        name = "uniqueListOf ${elemType.name}";
        description = "list of unique ${elemType.description}";
        check = v: base.check v && hasNoDuplicates v;
        merge = path: defs:
          let
            res = base.merge path defs;
          in
          builtins.foldl' (seen: item:
            if builtins.elem item seen then
              builtins.throw "option '${showPath path}' contains duplicate item ${describeValue item}"
            else
              seen ++ [ item ]
          ) [ ] res;
      };

    attrsOfChecked = { keyCheck, keyDescription, elemType }: {
      name = "attrsOf ${elemType.name}";
      description = "attribute set of ${elemType.description}";
      check = v:
        builtins.isAttrs v
        && !(isSpecial v)
        && builtins.all (k: keyCheck k && elemType.check (builtins.getAttr k v)) (builtins.attrNames v);
      merge = path: defs:
        let
          expanded = builtins.concatMap (d: expandAttrDef path d.priority [ ] d.value) defs;
          emptyOk = checkEmptyConds expanded;
          allKeys = builtins.attrNames (builtins.foldl' (acc: d: acc // d.attrs) { } expanded);
          checkKeys = builtins.foldl' (_: k:
            if keyCheck k then true
            else builtins.throw "option '${showPath (path ++ [ k ])}' has invalid key '${k}': expected ${keyDescription}"
          ) true allKeys;
          entries = builtins.concatMap (k:
            let
              rawKeyDefs = builtins.concatMap (d:
                if builtins.hasAttr k d.attrs then
                  [ { priority = d.priority; value = wrapConds d.conds (builtins.getAttr k d.attrs); } ]
                else
                  [ ]
              ) expanded;
              discharged = builtins.concatMap (d: discharge d.priority d.value) rawKeyDefs;
            in
            if discharged == [ ] then
              [ ]
            else if isSubmoduleType elemType then
              [ { name = k; value = elemType.merge (path ++ [ k ]) discharged; } ]
            else
              let
                minPrio = builtins.foldl' (acc: d: if d.priority < acc then d.priority else acc)
                  (builtins.head discharged).priority discharged;
                highest = builtins.filter (d: d.priority == minPrio) discharged;
              in
              [ { name = k; value = elemType.merge (path ++ [ k ]) highest; } ]
          ) allKeys;
        in
        builtins.seq emptyOk (builtins.seq checkKeys (builtins.listToAttrs entries));
    };

    attrsOf = elemType: attrsOfChecked {
      keyCheck = _: true;
      keyDescription = "any string";
      inherit elemType;
    };

    submodule = moduleSpec:
      let
        baseModules = if builtins.isList moduleSpec then moduleSpec else [ moduleSpec ];
      in
      {
        name = "submodule";
        description = "submodule";
        isSubmodule = true;
        check = v: builtins.isAttrs v && !(isSpecial v);
        merge = path: defs:
          let
            subName =
              if path == [ ] then ""
              else builtins.elemAt path ((builtins.length path) - 1);
            userDefs = builtins.map (d:
              if builtins.isAttrs d.value || builtins.isFunction d.value then
                { inherit (d) priority; module = d.value; }
              else
                builtins.throw "option '${showPath path}' expects an attribute set (submodule), got ${describeValue d.value}"
            ) defs;
            evaled = evalModulesInternal {
              prefix = path;
              specialArgs = { name = subName; };
              inherit baseModules;
              priorityModules = userDefs;
            };
          in
          evaled.config;
      };
  };

  callModule = mod: args:
    let
      fargs = builtins.functionArgs mod;
      effectiveArgs =
        if fargs == { } then args
        else builtins.intersectAttrs fargs args;
    in
    mod effectiveArgs;

  mergeOptionTrees = path: a: b:
    let
      allKeys = builtins.attrNames (a // b);
    in
    builtins.listToAttrs (builtins.map (k:
      let
        inA = builtins.hasAttr k a;
        inB = builtins.hasAttr k b;
        subPath = path ++ [ k ];
      in
      if inA && !inB then
        { name = k; value = builtins.getAttr k a; }
      else if !inA && inB then
        { name = k; value = builtins.getAttr k b; }
      else
        let
          va = builtins.getAttr k a;
          vb = builtins.getAttr k b;
        in
        if isOption va || isOption vb then
          builtins.throw "duplicate option declaration at '${showPath subPath}'"
        else if builtins.isAttrs va && builtins.isAttrs vb then
          { name = k; value = mergeOptionTrees subPath va vb; }
        else
          builtins.throw "incompatible option tree at '${showPath subPath}'"
    ) allKeys);

  evalOptionTree = path: optNode: defs:
    if isOption optNode then
      let
        discharged = builtins.concatMap (d: discharge d.priority d.value) defs;
        rawVal =
          if discharged == [ ] then
            if optNode.hasDefault then
              optNode.type.merge path [ { priority = 1500; value = optNode.default; } ]
            else
              builtins.throw "required option '${showPath path}' is not set"
          else if isSubmoduleType optNode.type then
            optNode.type.merge path discharged
          else
            let
              minPrio = builtins.foldl' (acc: d: if d.priority < acc then d.priority else acc)
                (builtins.head discharged).priority discharged;
              highest = builtins.filter (d: d.priority == minPrio) discharged;
            in
            optNode.type.merge path highest;
      in
      if optNode.hasApply then optNode.apply rawVal else rawVal
    else
      let
        expanded = builtins.concatMap (d: expandAttrDef path d.priority [ ] d.value) defs;
        emptyOk = checkEmptyConds expanded;
        checkUnknown = builtins.foldl' (_: d:
          let
            bad = builtins.filter (k: !(builtins.hasAttr k optNode)) (builtins.attrNames d.attrs);
          in
          if bad != [ ] then
            builtins.throw "unknown option '${showPath (path ++ [ (builtins.head bad) ])}'"
          else
            true
        ) true expanded;
        evaluated = builtins.mapAttrs (k: subOpt:
          let
            childDefs = builtins.concatMap (d:
              if builtins.hasAttr k d.attrs then
                [ { priority = d.priority; value = wrapConds d.conds (builtins.getAttr k d.attrs); } ]
              else
                [ ]
            ) expanded;
          in
          evalOptionTree (path ++ [ k ]) subOpt childDefs
        ) optNode;
      in
      builtins.seq emptyOk (builtins.seq checkUnknown evaluated);

  evalModulesInternal = { prefix ? [ ], specialArgs ? { }, baseModules ? [ ], priorityModules ? [ ] }:
    let
      moduleArgs = {
        config = finalConfig;
        inherit lib;
      } // specialArgs;

      flattenModule = priority: mod:
        let
          raw =
            if builtins.isFunction mod then callModule mod moduleArgs
            else if builtins.isAttrs mod then mod
            else builtins.throw "option '${showPath prefix}': module must be an attribute set or function, got ${describeValue mod}";
        in
        if isSpecial raw then
          [ { inherit priority; options = { }; config = raw; } ]
        else
          let
            hasImports = builtins.hasAttr "imports" raw;
            hasOptions = builtins.hasAttr "options" raw;
            hasConfig = builtins.hasAttr "config" raw;
            impList =
              if !hasImports then [ ]
              else if builtins.isList raw.imports then raw.imports
              else builtins.throw "option '${showPath prefix}': 'imports' must be a list, got ${describeValue raw.imports}";
            imported = builtins.concatMap (m: flattenModule priority m) impList;
            own =
              if hasOptions || hasConfig then
                let
                  extraKeys = builtins.filter
                    (k: !(builtins.elem k [ "imports" "options" "config" ]))
                    (builtins.attrNames raw);
                in
                if extraKeys != [ ] then
                  builtins.throw "option '${showPath prefix}': module with 'options'/'config' has unexpected attribute '${builtins.head extraKeys}'"
                else
                  {
                    inherit priority;
                    options =
                      if !hasOptions then { }
                      else if builtins.isAttrs raw.options then raw.options
                      else builtins.throw "option '${showPath prefix}': 'options' must be an attribute set, got ${describeValue raw.options}";
                    config = if hasConfig then raw.config else { };
                  }
              else
                {
                  inherit priority;
                  options = { };
                  config = builtins.removeAttrs raw [ "imports" ];
                };
          in
          imported ++ [ own ];

      allInputs =
        (builtins.map (m: { priority = 100; module = m; }) baseModules)
        ++ priorityModules;

      flattened = builtins.concatMap (entry: flattenModule entry.priority entry.module) allInputs;

      optionTree = builtins.foldl'
        (acc: m: mergeOptionTrees prefix acc m.options)
        { }
        flattened;

      allConfigDefs = builtins.map (m: { priority = m.priority; value = m.config; }) flattened;

      finalConfig = evalOptionTree prefix optionTree allConfigDefs;
    in
    {
      options = optionTree;
      config = finalConfig;
    };

  evalModules = { modules, specialArgs ? { } }:
    let
      res = evalModulesInternal {
        prefix = [ ];
        inherit specialArgs;
        baseModules = modules;
        priorityModules = [ ];
      };
    in
    {
      options = res.options;
      config = builtins.deepSeq res.config res.config;
    };

  # Helpers for omitting null/optional fields when rendering canonical Site Model JSON.
  optionalAttrs = cond: attrs: if cond then attrs else { };
  optionalAttr = name: value:
    if value == null then { }
    else builtins.listToAttrs [ { inherit name value; } ];

  lib = {
    inherit
      mkOption
      mkIf
      mkOverride
      mkDefault
      mkForce
      mkMerge
      types
      evalModules
      optionalAttrs
      optionalAttr
      showPath
      ;
  };
in
lib
