# FEM-SKB - Sealed Knowledge Base

## Overview

FEM-SKB provides knowledge crystallization and SEAL codec for binary serialization.

## Architecture

### Core Modules

- **seal.rs** - SEAL codec for knowledge serialization
- **registry.rs** - SKB entry registry with FEH hashing
- **compiler.rs** - Semantic transformations
- **rcbind.rs** - RAC binding integration
- **dim.rs** - Dimension tracking
- **indexing.rs** - Knowledge indexing
- **binary.rs** - Binary format handling
- **types.rs** - Core type definitions

## Pipeline

```
RIPE (raw) → SKB FEM (crystallize) → hacedle/x/loader/skb (load)
```

## Features

- FEH (Feature Engine Hash) for knowledge integrity
- SEAL codec for efficient serialization
- Semantic validation during crystallization

## Status

- **Phase**: Production ready
- **Authority**: HACEDLE