defmodule Hive.Core do
  @moduledoc """
  Per-log GenServer that owns the storage handle, enforces the append-only
  prefix invariant, and pushes HEAD frames to attached replication sessions.

  Start via `Hive.create/2`, `Hive.open/1`, or `Hive.reader/2` — all of
  which go through `Hive.CoreSupervisor`.
  """

  use GenServer, restart: :temporary

  alias Hive.{MerkleTree, Storage}

  @doc "Start a Core process under Hive.CoreSupervisor."
  def start_link(opts) do
    discovery_key = Keyword.fetch!(opts, :discovery_key)
    path = Keyword.fetch!(opts, :path)
    GenServer.start_link(__MODULE__, opts, name: via(discovery_key, path))
  end

  @doc "Append one block or a list of blocks. Writer only."
  def append(core, blocks) when is_list(blocks) do
    GenServer.call(core, {:append, blocks})
  end

  def append(core, block) when is_binary(block) do
    GenServer.call(core, {:append, [block]})
  end

  @doc "Retrieve the block at `index` from the local verified prefix."
  def get(core, index) do
    GenServer.call(core, {:get, index})
  end

  @doc "Number of locally verified blocks."
  def length(core) do
    GenServer.call(core, :length)
  end

  @doc "Length from the best verified signed head (may exceed local length for readers)."
  def head_length(core) do
    GenServer.call(core, :head_length)
  end

  @doc "Info map: public_key, discovery_key, length, head_length, writable, path."
  def info(core) do
    GenServer.call(core, :info)
  end

  @doc "Public key of this log."
  def public_key(core) do
    GenServer.call(core, :public_key)
  end

  @doc "Current best signed head, or nil."
  def head(core) do
    GenServer.call(core, :head)
  end

  @doc "Block at `index` plus its Merkle proof for the current length."
  def proof(core, index) do
    GenServer.call(core, {:proof, index})
  end

  @doc """
  Insert a block verified against a remote head.

  Core is the sole verifier: it calls `verify_head` and `MerkleTree.verify`
  internally before persisting anything. Requires `index == state.length`
  (contiguous prefix invariant).
  """
  def insert_verified(core, index, block, nodes, remote_head) do
    GenServer.call(core, {:insert_verified, index, block, nodes, remote_head})
  end

  @doc """
  Adopt a remote signed head (Core verifies the signature; rejects invalid
  ones). Adopts only if head.length > current head.length.
  """
  def adopt_head(core, raw_head) do
    GenServer.call(core, {:adopt_head, raw_head})
  end

  @doc "Attach a replication session. Core pushes HEAD frames on local head changes."
  def attach_session(core, pid, transport, conn) do
    GenServer.call(core, {:attach_session, pid, transport, conn})
  end

  @doc "Stop the core and close storage."
  def close(core) do
    GenServer.stop(core, :normal)
  end

  @impl true
  def init(opts) do
    mode = Keyword.fetch!(opts, :mode)
    path = Keyword.fetch!(opts, :path)

    case init_storage(mode, path, opts) do
      {:ok, state} -> {:ok, state}
      {:error, reason} -> {:stop, reason}
    end
  end

  defp init_storage(:create, path, opts) do
    key_pair =
      case Keyword.get(opts, :key_pair) do
        nil -> Hiveswarm.Crypto.generate_key_pair()
        kp -> kp
      end

    with {:ok, storage} <- Storage.create(path, key_pair) do
      get_node = make_get_node(storage)
      root_h = MerkleTree.root_hash(0, get_node)
      head = MerkleTree.sign_head(0, root_h, key_pair.secret_key)
      :ok = Storage.put_head(storage, head)

      {:ok,
       %{
         mode: :writer,
         path: path,
         public_key: key_pair.public_key,
         secret_key: key_pair.secret_key,
         storage: storage,
         length: 0,
         head: head,
         sessions: %{}
       }}
    end
  end

  defp init_storage(:open, path, _opts) do
    with {:ok, storage, head} <- Storage.open(path) do
      secret_key = Storage.secret_key(storage)
      mode = if secret_key, do: :writer, else: :reader
      length = Storage.block_count(storage)

      {:ok,
       %{
         mode: mode,
         path: path,
         public_key: Storage.public_key(storage),
         secret_key: secret_key,
         storage: storage,
         length: length,
         head: head,
         sessions: %{}
       }}
    end
  end

  defp init_storage(:reader, path, opts) do
    public_key = Keyword.fetch!(opts, :public_key)
    key_pair = %{public_key: public_key}

    with {:ok, storage} <- Storage.create(path, key_pair) do
      {:ok,
       %{
         mode: :reader,
         path: path,
         public_key: public_key,
         secret_key: nil,
         storage: storage,
         length: 0,
         head: nil,
         sessions: %{}
       }}
    end
  end

  @impl true
  def handle_call({:append, _blocks}, _from, %{mode: :reader} = state) do
    {:reply, {:error, :not_writable}, state}
  end

  def handle_call({:append, blocks}, _from, state) do
    case do_append(blocks, state) do
      {:ok, new_state} -> {:reply, {:ok, new_state.length}, new_state}
      {:error, _} = err -> {:reply, err, state}
    end
  end

  def handle_call({:get, index}, _from, state) do
    {:reply, Storage.get_block(state.storage, index), state}
  end

  def handle_call(:length, _from, state) do
    {:reply, state.length, state}
  end

  def handle_call(:head_length, _from, state) do
    head_len = if state.head, do: state.head.length, else: 0
    {:reply, head_len, state}
  end

  def handle_call(:info, _from, state) do
    discovery_key = Hiveswarm.Crypto.hash("hive-discovery" <> state.public_key)
    head_len = if state.head, do: state.head.length, else: 0

    info = %{
      public_key: state.public_key,
      discovery_key: discovery_key,
      length: state.length,
      head_length: head_len,
      writable: state.mode == :writer,
      path: state.path
    }

    {:reply, info, state}
  end

  def handle_call(:public_key, _from, state) do
    {:reply, state.public_key, state}
  end

  def handle_call(:head, _from, state) do
    {:reply, state.head, state}
  end

  def handle_call({:proof, index}, _from, state) do
    get_node = make_get_node(state.storage)

    case Storage.get_block(state.storage, index) do
      {:ok, block} ->
        nodes = MerkleTree.proof(index, state.length, get_node)
        {:reply, {:ok, block, nodes}, state}

      err ->
        {:reply, err, state}
    end
  end

  def handle_call({:insert_verified, index, block, nodes, remote_head}, _from, state) do
    with :ok <- MerkleTree.verify_head(remote_head, state.public_key),
         :ok <- check_index(index, state.length),
         {:ok, verified_nodes} <-
           MerkleTree.verify(index, block, nodes, remote_head.length, remote_head.root_hash),
         {:ok, new_storage} <-
           Storage.append_block(state.storage, index, block, verified_nodes, remote_head) do
      new_length = state.length + 1

      new_state =
        %{state | storage: new_storage, length: new_length}
        |> maybe_adopt_head(remote_head)

      {:reply, {:ok, new_state.length}, new_state}
    else
      {:error, reason} -> {:reply, {:error, reason}, state}
    end
  end

  def handle_call({:adopt_head, raw_head}, _from, state) do
    case MerkleTree.verify_head(raw_head, state.public_key) do
      {:error, :invalid_signature} ->
        {:reply, {:error, :invalid_signature}, state}

      :ok ->
        current_len = if state.head, do: state.head.length, else: -1

        if raw_head.length > current_len do
          :ok = Storage.put_head(state.storage, raw_head)
          new_state = %{state | head: raw_head}
          push_head_to_sessions(new_state)
          {:reply, :adopted, new_state}
        else
          {:reply, :ignored, state}
        end
    end
  end

  def handle_call({:attach_session, pid, transport, conn}, _from, state) do
    case Map.get(state.sessions, pid) do
      {old_ref, old_transport, old_conn} ->
        Process.demonitor(old_ref, [:flush])
        _ = old_transport.close(old_conn)

      nil ->
        :ok
    end

    ref = Process.monitor(pid)
    new_sessions = Map.put(state.sessions, pid, {ref, transport, conn})
    {:reply, :ok, %{state | sessions: new_sessions}}
  end

  @impl true
  def handle_info({:DOWN, _ref, :process, pid, _reason}, state) do
    {:noreply, %{state | sessions: Map.delete(state.sessions, pid)}}
  end

  def handle_info(_, state), do: {:noreply, state}

  @impl true
  def terminate(_reason, state) do
    Storage.close(state.storage)
    :ok
  end

  defp via(discovery_key, path) do
    {:via, Registry, {Hive.Registry, {discovery_key, path}}}
  end

  defp make_get_node(storage) do
    fn flat_index ->
      case Storage.get_node(storage, flat_index) do
        {:ok, hash} -> hash
        {:error, :missing} -> <<0::256>>
      end
    end
  end

  defp do_append([], state), do: {:ok, state}

  defp do_append([block | rest], state) do
    index = state.length
    get_node = make_get_node(state.storage)
    leaf_h = MerkleTree.leaf_hash(block)
    nodes = MerkleTree.nodes_for_append(index, leaf_h, get_node)
    new_length = index + 1

    get_node_with_new = fn fi ->
      case Enum.find(nodes, fn {f, _} -> f == fi end) do
        {_, h} -> h
        nil -> get_node.(fi)
      end
    end

    root_h = MerkleTree.root_hash(new_length, get_node_with_new)
    head = MerkleTree.sign_head(new_length, root_h, state.secret_key)

    case Storage.append_block(state.storage, index, block, nodes, head) do
      {:ok, new_storage} ->
        new_state = %{state | storage: new_storage, length: new_length, head: head}
        push_head_to_sessions(new_state)
        do_append(rest, new_state)

      {:error, _} = err ->
        err
    end
  end

  # Adopt remote_head only if it is strictly newer than current head.
  # Signature already verified by the caller (insert_verified).
  defp maybe_adopt_head(state, remote_head) do
    current_len = if state.head, do: state.head.length, else: -1

    if remote_head.length > current_len do
      :ok = Storage.put_head(state.storage, remote_head)
      new_state = %{state | head: remote_head}
      push_head_to_sessions(new_state)
      new_state
    else
      state
    end
  end

  defp check_index(index, index), do: :ok
  defp check_index(_index, _length), do: {:error, :wrong_index}

  defp push_head_to_sessions(%{head: head, sessions: sessions}) do
    frame = Hive.Protocol.encode(%Hive.Protocol.Head{head: head})
    conns = for {_pid, {_ref, transport, conn}} <- sessions, do: {transport, conn}

    # Sends run off the Core process: a slow peer socket must not block
    # appends. Best-effort; sessions detect dead conns themselves.
    Task.start(fn ->
      Enum.each(conns, fn {transport, conn} ->
        _ = transport.send(conn, frame)
      end)
    end)

    :ok
  end
end
