//! Compiled protobuf descriptor schema for `META-INF/descriptor.pb`.
//!
//! Field tags and wire types match the Aegyce OS `1.0` binary descriptor format
//! byte-for-byte with zero external daemon or runtime protocol dependencies.

/// Compiled binary descriptor stored uncompressed at `META-INF/descriptor.pb`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct AgentDescriptorPb {
    #[prost(uint32, tag = "1")]
    pub schema_version: u32,
    #[prost(string, tag = "2")]
    pub agent_id: String,
    #[prost(string, tag = "3")]
    pub name: String,
    #[prost(string, tag = "4")]
    pub kind: String,
    #[prost(string, tag = "5")]
    pub agent_version: String,
    #[prost(string, tag = "6")]
    pub summary: String,
    #[prost(string, tag = "7")]
    pub source_namespace: String,
    #[prost(string, tag = "8")]
    pub source_name: String,
    #[prost(string, tag = "9")]
    pub python_minor: String,
    #[prost(string, repeated, tag = "10")]
    pub python_dependencies: Vec<String>,
    #[prost(string, optional, tag = "11")]
    pub pypi_index_url: Option<String>,
    #[prost(string, repeated, tag = "12")]
    pub routing_domains: Vec<String>,
    #[prost(string, repeated, tag = "13")]
    pub routing_scope: Vec<String>,
    #[prost(string, repeated, tag = "14")]
    pub routing_excludes: Vec<String>,
    #[prost(string, repeated, tag = "15")]
    pub permissions: Vec<String>,
    #[prost(message, repeated, tag = "16")]
    pub tools: Vec<AgentToolDescriptor>,
    #[prost(message, repeated, tag = "17")]
    pub mcp_servers: Vec<AgentMcpDescriptor>,
    #[prost(message, repeated, tag = "18")]
    pub hooks: Vec<AgentHookDescriptor>,
    #[prost(message, repeated, tag = "19")]
    pub knowledge_entries: Vec<AgentKnowledgeIndexEntry>,
    #[prost(message, optional, tag = "20")]
    pub memory_schema: Option<AgentMemorySchemaDescriptor>,
    #[prost(message, repeated, tag = "21")]
    pub shared_memories: Vec<AgentSharedMemoryEntry>,
    #[prost(string, tag = "22")]
    pub toml_sources_sha256: String,
}

/// Compiled tool entry from `tools/<id>/tool.toml`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct AgentToolDescriptor {
    #[prost(string, tag = "1")]
    pub tool_id: String,
    #[prost(string, tag = "2")]
    pub name: String,
    #[prost(string, tag = "3")]
    pub description: String,
    #[prost(string, tag = "4")]
    pub entrypoint: String,
    #[prost(string, tag = "5")]
    pub runtime: String,
    #[prost(string, repeated, tag = "6")]
    pub permissions: Vec<String>,
    #[prost(bytes = "vec", tag = "7")]
    pub input_schema_json: Vec<u8>,
}

/// Compiled MCP server entry from `mcp/mcp.toml`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct AgentMcpDescriptor {
    #[prost(string, tag = "1")]
    pub server_id: String,
    #[prost(string, tag = "2")]
    pub transport: String,
    #[prost(string, optional, tag = "3")]
    pub command: Option<String>,
    #[prost(string, repeated, tag = "4")]
    pub args: Vec<String>,
    #[prost(string, optional, tag = "5")]
    pub url: Option<String>,
    #[prost(message, repeated, tag = "6")]
    pub env: Vec<AgentKeyValue>,
}

/// Key-value environment entry for an MCP server.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct AgentKeyValue {
    #[prost(string, tag = "1")]
    pub key: String,
    #[prost(string, tag = "2")]
    pub value: String,
}

/// Compiled lifecycle hook entry from `agent.toml`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct AgentHookDescriptor {
    #[prost(string, tag = "1")]
    pub hook_id: String,
    #[prost(string, tag = "2")]
    pub event: String,
    #[prost(string, tag = "3")]
    pub handler: String,
}

/// Compiled knowledge entry from `knowledge/index.toml`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct AgentKnowledgeIndexEntry {
    #[prost(string, tag = "1")]
    pub entry_id: String,
    #[prost(string, tag = "2")]
    pub path: String,
    #[prost(string, tag = "3")]
    pub title: String,
    #[prost(string, repeated, tag = "4")]
    pub tags: Vec<String>,
}

/// Compiled structured memory schema from `memory/schema.toml`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct AgentMemorySchemaDescriptor {
    #[prost(uint32, tag = "1")]
    pub schema_version: u32,
    #[prost(message, repeated, tag = "2")]
    pub fields: Vec<AgentMemoryFieldDescriptor>,
}

/// Compiled field entry within [`AgentMemorySchemaDescriptor`].
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct AgentMemoryFieldDescriptor {
    #[prost(string, tag = "1")]
    pub name: String,
    #[prost(string, tag = "2")]
    pub field_type: String,
    #[prost(bool, tag = "3")]
    pub is_required: bool,
    #[prost(string, optional, tag = "4")]
    pub description: Option<String>,
}

/// Compiled sanitized shared memory entry from `memory/shared/<id>.toml`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct AgentSharedMemoryEntry {
    #[prost(string, tag = "1")]
    pub memory_id: String,
    #[prost(string, tag = "2")]
    pub category: String,
    #[prost(string, tag = "3")]
    pub content: String,
    #[prost(string, repeated, tag = "4")]
    pub tags: Vec<String>,
}
