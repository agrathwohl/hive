defmodule Hive.Storage do
  @moduledoc """
  Per-core on-disk persistence for a Hive append-only log.

  Each core lives in its own directory containing:

  - `key.pub`    — 32-byte Ed25519 public key (always present)
  - `key.secret` — 32-byte Ed25519 seed (writers only; mode 0600)
  - `data`       — concatenated raw block bytes
  - `index`      — 12 bytes per block: `<<offset::64, len::32>>`
  - `tree`       — 40 bytes per node at `flat_index * 40`: `<<size::64, hash::32B>>` (sparse; pwrite/pread)
  - `head`       — 104 bytes: `<<length::64, root_hash::32B, signature::64B>>`

  All file I/O uses `:file` in raw binary mode for direct OS calls.
  """

  @max_block_size 1_048_576

  # 12 bytes: <<offset::64, len::32>>
  @index_record_size 12

  # 40 bytes per node slot: <<size::64, hash::32B>>
  @tree_record_size 40

  # 104 bytes: <<length::64, root_hash::32B, sig::64B>>

  defstruct [
    :path,
    :pub_key,
    :secret_key,
    :data_fd,
    :index_fd,
    :tree_fd,
    :block_count
  ]

  @type t :: %__MODULE__{
          path: Path.t(),
          pub_key: binary(),
          secret_key: binary() | nil,
          data_fd: :file.fd(),
          index_fd: :file.fd(),
          tree_fd: :file.fd(),
          block_count: non_neg_integer()
        }

  @type head :: %{
          length: non_neg_integer(),
          root_hash: <<_::256>>,
          signature: <<_::512>>
        }

  @doc """
  Create a new core directory at `path`.

  Writes `key.pub` always; writes `key.secret` (chmod 0600) only when
  `key_pair` includes a `:secret_key`. Returns `{:error, :already_exists}`
  if `key.pub` is already present.
  """
  @spec create(Path.t(), map()) :: {:ok, t()} | {:error, term()}
  def create(path, key_pair) do
    pub_path = Path.join(path, "key.pub")

    if File.exists?(pub_path) do
      {:error, :already_exists}
    else
      with :ok <- File.mkdir_p(path),
           :ok <- File.write(pub_path, key_pair.public_key),
           :ok <- maybe_write_secret(path, key_pair),
           {:ok, st} <- open_handles(path, key_pair.public_key, Map.get(key_pair, :secret_key)) do
        {:ok, st}
      end
    end
  end

  @doc """
  Open an existing core directory.

  Loads keys (secret optional), reads the current head, then performs
  crash recovery: if `data`/`index`/`tree` contain more blocks than
  `head.length` implies, all three files are truncated back to exactly
  `head.length` blocks. Returns `{:ok, storage, head_or_nil}`.
  """
  @spec open(Path.t()) :: {:ok, t(), head() | nil} | {:error, term()}
  def open(path) do
    pub_path = Path.join(path, "key.pub")
    secret_path = Path.join(path, "key.secret")

    with {:ok, pub_key} <- File.read(pub_path) do
      secret_key =
        case File.read(secret_path) do
          {:ok, sk} -> sk
          {:error, _} -> nil
        end

      with {:ok, st} <- open_handles(path, pub_key, secret_key) do
        head = read_head(st)
        expected_blocks = if head, do: head.length, else: 0
        st = recover(st, expected_blocks)
        {:ok, st, head}
      end
    end
  end

  @doc """
  Append a block to the log.

  `index` must equal the current `block_count`; returns
  `{:error, :wrong_index}` otherwise. Blocks larger than 1 MiB return
  `{:error, :block_too_large}`.

  Write order (crash-safe — do not reorder):
  1. Append block bytes to `data`.
  2. Append 12-byte index record.
  3. Pwrite each `{flat_index, size, hash}` node into `tree`.
  4. fsync data, index, tree.
  5. Atomic head replace: write `head.tmp`, fsync, rename to `head`.

  Returns `{:ok, updated_storage}`.
  """
  @spec append_block(
          t(),
          non_neg_integer(),
          binary(),
          [{non_neg_integer(), non_neg_integer(), binary()}],
          head()
        ) ::
          {:ok, t()} | {:error, term()}
  def append_block(%__MODULE__{block_count: bc} = st, index, _block, _nodes, _head)
      when index != bc do
    _ = st
    {:error, :wrong_index}
  end

  def append_block(_st, _index, block, _nodes, _head)
      when byte_size(block) > @max_block_size do
    {:error, :block_too_large}
  end

  def append_block(%__MODULE__{} = st, _index, block, nodes, head) do
    {:ok, data_offset} = :file.position(st.data_fd, :eof)

    block_len = byte_size(block)
    index_record = <<data_offset::64, block_len::32>>

    :ok = :file.write(st.data_fd, block)
    :ok = :file.write(st.index_fd, index_record)

    Enum.each(nodes, fn {flat_index, size, hash} ->
      :ok =
        :file.pwrite(st.tree_fd, flat_index * @tree_record_size, <<size::64, hash::binary-32>>)
    end)

    # fsync data, index, tree before touching head — crash between here and
    # the rename below leaves head pointing to the previous consistent state.
    :ok = :file.sync(st.data_fd)
    :ok = :file.sync(st.index_fd)
    :ok = :file.sync(st.tree_fd)

    :ok = atomic_write_head(st.path, head)

    {:ok, %{st | block_count: st.block_count + 1}}
  end

  @doc """
  Atomically replace the `head` file without writing a block.

  Used by readers to persist a newer verified remote head.
  """
  @spec put_head(t(), head()) :: :ok
  def put_head(%__MODULE__{} = st, head) do
    atomic_write_head(st.path, head)
  end

  @doc """
  Read block at `index`. Returns `{:error, :out_of_range}` for indexes
  beyond `block_count - 1`.
  """
  @spec get_block(t(), non_neg_integer()) :: {:ok, binary()} | {:error, :out_of_range}
  def get_block(%__MODULE__{block_count: bc}, index) when index >= bc do
    _ = bc
    {:error, :out_of_range}
  end

  def get_block(%__MODULE__{} = st, index) do
    index_offset = index * @index_record_size

    with {:ok, <<data_offset::64, len::32>>} <-
           :file.pread(st.index_fd, index_offset, @index_record_size),
         {:ok, block} <- :file.pread(st.data_fd, data_offset, len) do
      {:ok, block}
    end
  end

  @doc """
  Read the `{size, hash}` node stored at `flat_index` in the tree file.

  Returns `{:error, :missing}` when the slot has never been written
  (read past EOF) or contains an all-zero record.
  """
  @spec get_node(t(), non_neg_integer()) ::
          {:ok, {non_neg_integer(), <<_::256>>}} | {:error, :missing}
  def get_node(%__MODULE__{} = st, flat_index) do
    offset = flat_index * @tree_record_size

    case :file.pread(st.tree_fd, offset, @tree_record_size) do
      {:ok, <<0::320>>} -> {:error, :missing}
      {:ok, <<size::64, hash::binary-32>>} -> {:ok, {size, hash}}
      _ -> {:error, :missing}
    end
  end

  @doc "Number of blocks currently stored."
  @spec block_count(t()) :: non_neg_integer()
  def block_count(%__MODULE__{block_count: n}), do: n

  @doc "Ed25519 public key (32 bytes)."
  @spec public_key(t()) :: binary()
  def public_key(%__MODULE__{pub_key: k}), do: k

  @doc "Ed25519 secret key seed (32 bytes), or `nil` for read-only cores."
  @spec secret_key(t()) :: binary() | nil
  def secret_key(%__MODULE__{secret_key: k}), do: k

  @doc "Close all open file handles."
  @spec close(t()) :: :ok
  def close(%__MODULE__{} = st) do
    :file.close(st.data_fd)
    :file.close(st.index_fd)
    :file.close(st.tree_fd)
    :ok
  end

  defp maybe_write_secret(_path, %{secret_key: nil}), do: :ok
  defp maybe_write_secret(_path, key_pair) when not is_map_key(key_pair, :secret_key), do: :ok

  defp maybe_write_secret(path, %{secret_key: sk}) when is_binary(sk) do
    secret_path = Path.join(path, "key.secret")

    with :ok <- File.write(secret_path, sk) do
      File.chmod(secret_path, 0o600)
    end
  end

  defp open_handles(path, pub_key, secret_key) do
    flags = [:read, :write, :binary, :raw]

    with {:ok, data_fd} <- :file.open(to_charlist(Path.join(path, "data")), flags),
         {:ok, index_fd} <- :file.open(to_charlist(Path.join(path, "index")), flags),
         {:ok, tree_fd} <- :file.open(to_charlist(Path.join(path, "tree")), flags) do
      {:ok, index_size} = :file.position(index_fd, :eof)
      block_count = div(index_size, @index_record_size)

      :file.position(data_fd, :eof)
      :file.position(index_fd, :eof)

      {:ok,
       %__MODULE__{
         path: path,
         pub_key: pub_key,
         secret_key: secret_key,
         data_fd: data_fd,
         index_fd: index_fd,
         tree_fd: tree_fd,
         block_count: block_count
       }}
    end
  end

  defp read_head(%__MODULE__{path: path}) do
    case File.read(Path.join(path, "head")) do
      {:ok, <<length::64, root_hash::binary-32, signature::binary-64>>} ->
        %{length: length, root_hash: root_hash, signature: signature}

      _ ->
        nil
    end
  end

  defp recover(%__MODULE__{} = st, expected_blocks) do
    if st.block_count <= expected_blocks do
      st
    else
      new_index_size = expected_blocks * @index_record_size

      new_data_size =
        if expected_blocks == 0 do
          0
        else
          last_kept = expected_blocks - 1

          {:ok, <<data_offset::64, len::32>>} =
            :file.pread(st.index_fd, last_kept * @index_record_size, @index_record_size)

          data_offset + len
        end

      # Tree is sparse (pwrite); truncate to the ceiling slot for expected_blocks.
      # Flat indexes 0..(2*expected_blocks - 1) are the only slots that can exist.
      new_tree_size = 2 * expected_blocks * @tree_record_size

      {:ok, _} = :file.position(st.data_fd, new_data_size)
      :ok = :file.truncate(st.data_fd)
      {:ok, _} = :file.position(st.index_fd, new_index_size)
      :ok = :file.truncate(st.index_fd)
      {:ok, _} = :file.position(st.tree_fd, new_tree_size)
      :ok = :file.truncate(st.tree_fd)

      :file.position(st.data_fd, :eof)
      :file.position(st.index_fd, :eof)

      %{st | block_count: expected_blocks}
    end
  end

  defp encode_head(%{length: length, root_hash: root_hash, signature: signature}) do
    <<length::64, root_hash::binary-32, signature::binary-64>>
  end

  # Atomic replace: write head.tmp → fsync → rename. The rename is the commit
  # point; a crash before it leaves head pointing to the previous valid state.
  defp atomic_write_head(path, head) do
    tmp_path = Path.join(path, "head.tmp")
    head_path = Path.join(path, "head")
    encoded = encode_head(head)

    with :ok <- File.write(tmp_path, encoded),
         {:ok, tmp_fd} <- :file.open(to_charlist(tmp_path), [:read, :binary, :raw]),
         :ok <- :file.sync(tmp_fd),
         :ok <- :file.close(tmp_fd) do
      File.rename(tmp_path, head_path)
    end
  end
end
