defmodule Hive do
  @moduledoc """
  Public facade for Hive append-only logs.

  All functions delegate to `Hive.Core` GenServer processes managed under
  `Hive.CoreSupervisor`. Use `create/2`, `open/1`, or `reader/2` to obtain
  a pid, then pass it to the other functions.
  """

  alias Hive.Core

  @doc """
  Create a new writer log at `path`.

  `opts` may include `key_pair: %{public_key: <<32B>>, secret_key: <<32B>>}`;
  if omitted a fresh Ed25519 key pair is generated.
  """
  @spec create(Path.t(), keyword()) :: {:ok, pid()} | {:error, term()}
  def create(path, opts \\ []) do
    key_pair =
      case Keyword.get(opts, :key_pair) do
        nil -> Hiveswarm.Crypto.generate_key_pair()
        kp -> kp
      end

    discovery_key = Hive.MerkleTree.discovery_key(key_pair.public_key)
    opts_with_kp = Keyword.put(opts, :key_pair, key_pair)

    DynamicSupervisor.start_child(
      Hive.CoreSupervisor,
      {Core, [mode: :create, path: path, discovery_key: discovery_key] ++ opts_with_kp}
    )
  end

  @doc "Open an existing log at `path`. Writer if `key.secret` is present."
  @spec open(Path.t()) :: {:ok, pid()} | {:error, term()}
  def open(path) do
    with {:ok, pub_key} <- File.read(Path.join(path, "key.pub")) do
      discovery_key = Hive.MerkleTree.discovery_key(pub_key)

      DynamicSupervisor.start_child(
        Hive.CoreSupervisor,
        {Core, [mode: :open, path: path, discovery_key: discovery_key]}
      )
    end
  end

  @doc """
  Start a reader core for a log identified by `public_key`, storing data at `path`.
  No secret key; blocks are populated via replication.
  """
  @spec reader(binary(), Path.t()) :: {:ok, pid()} | {:error, term()}
  def reader(public_key, path) do
    discovery_key = Hive.MerkleTree.discovery_key(public_key)

    DynamicSupervisor.start_child(
      Hive.CoreSupervisor,
      {Core, [mode: :reader, path: path, public_key: public_key, discovery_key: discovery_key]}
    )
  end

  @doc """
  Append one block (binary) or a list of blocks to a writer core.

  Returns `{:ok, new_length}` or `{:error, :not_writable | :block_too_large}`.
  """
  @spec append(pid(), binary() | [binary()]) :: {:ok, non_neg_integer()} | {:error, term()}
  def append(core, block_or_blocks), do: Core.append(core, block_or_blocks)

  @doc "Retrieve the block at `index` from the local verified prefix."
  @spec get(pid(), non_neg_integer()) :: {:ok, binary()} | {:error, :out_of_range}
  def get(core, index), do: Core.get(core, index)

  @doc "Number of locally verified blocks."
  @spec length(pid()) :: non_neg_integer()
  def length(core), do: Core.length(core)

  @doc "Length from the best verified signed head."
  @spec head_length(pid()) :: non_neg_integer()
  def head_length(core), do: Core.head_length(core)

  @doc "Info map: `public_key`, `discovery_key`, `length`, `head_length`, `writable`, `path`."
  @spec info(pid()) :: map()
  def info(core), do: Core.info(core)

  @doc "Ed25519 public key (32 bytes) identifying this log."
  @spec public_key(pid()) :: binary()
  def public_key(core), do: Core.public_key(core)

  @doc "Discovery key derived from the public key (32 bytes)."
  @spec discovery_key(pid()) :: binary()
  def discovery_key(core) do
    Hive.MerkleTree.discovery_key(Core.public_key(core))
  end

  @doc "Look up a running Core pid by its discovery key. Prefers the core with the longest local prefix."
  @spec whereis(binary()) :: pid() | nil
  def whereis(discovery_key) do
    case Registry.select(Hive.Registry, [
           {{:"$1", :"$2", :_}, [{:==, {:element, 1, :"$1"}, discovery_key}], [:"$2"]}
         ]) do
      [] -> nil
      [pid] -> pid
      pids -> Enum.max_by(pids, &Core.length/1)
    end
  end

  @doc "Start an outbound replication session to host:port for the given core."
  @spec replicate(pid(), String.t(), non_neg_integer(), keyword()) ::
          {:ok, pid()} | {:error, term()}
  def replicate(core, host, port, opts \\ []),
    do: Hive.Replication.connect(core, host, port, opts)

  @doc "Stop the core and close its storage files."
  @spec close(pid()) :: :ok
  def close(core), do: Core.close(core)

  @doc "Announce a writer core's replication endpoint in the DHT."
  @spec announce(pid()) :: :ok
  def announce(core), do: Hive.Swarm.announce(core)

  @doc "Remove a core's DHT announcement."
  @spec unannounce(pid()) :: :ok
  def unannounce(core), do: Hive.Swarm.unannounce(core)

  @doc """
  Look up replication endpoints by core pid or discovery key binary.

  Returns `{:ok, [%{node_id: _, host: _, port: _}]}` — one entry per
  announcing peer — or `:not_found` when no peers are registered for this
  discovery key.
  """
  @spec lookup(pid() | binary()) ::
          {:ok, [%{node_id: binary(), host: String.t(), port: non_neg_integer()}]}
          | :not_found
  def lookup(core_or_dk), do: Hive.Swarm.lookup(core_or_dk)

  @doc """
  Connect a reader core to all writer endpoints announced in the DHT.

  Fans out `Hive.replicate/3` to every discovered endpoint and returns
  `{:ok, [session_pid]}`. Returns `{:error, :not_found}` when no endpoints
  are known for this core's discovery key.
  """
  @spec connect(pid()) :: {:ok, [pid()]} | {:error, :not_found}
  def connect(core), do: Hive.Swarm.connect(core)
end
