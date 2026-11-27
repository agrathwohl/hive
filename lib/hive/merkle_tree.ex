defmodule Hive.MerkleTree do
  @moduledoc """
  Merkle tree operations for Hive append-only logs.

  Implements the flat-tree Merkle structure over `Hive.FlatTree` indexing
  with Hypercore's hashing and signing scheme (Hypercore 11, manifest v1,
  one Ed25519 signer). A Hive log and a Hypercore with the same key pair and
  blocks have the same tree, the same root hash, and the same signatures.

  A node is `{flat_index, size, hash}`: `size` is the byte length of all
  blocks under the node. Hashes are 32-byte BLAKE2b (`Hive.Blake2b`).
  The tree is built by appending blocks one at a time; each append
  completes zero or more parent nodes deterministically.
  """

  alias Hive.{Blake2b, FlatTree}

  @type flat_index :: non_neg_integer()
  @type node_hash :: <<_::256>>
  @type node_entry :: {flat_index(), non_neg_integer(), node_hash()}
  @type get_node_fun :: (flat_index() -> {non_neg_integer(), node_hash()})

  # Domain separation bytes (hypercore-crypto: LEAF_TYPE, PARENT_TYPE, ROOT_TYPE).
  @leaf_type 0
  @parent_type 1
  @root_type 2

  # Hypercore namespaces (hypercore lib/caps.js): BLAKE2b(BLAKE2b("hypercore") <> <<i>>).
  @hypercore Blake2b.hash("hypercore")
  @tree_ns Blake2b.hash(@hypercore <> <<0>>)
  @manifest_ns Blake2b.hash(@hypercore <> <<3>>)
  @signer_ns Blake2b.hash(@hypercore <> <<4>>)

  @doc """
  Hypercore key of a log signed by `public_key`.

  This is the hash of Hypercore's default manifest v1 for one Ed25519
  signer. The preimage is the compact encoding of that manifest:
  version 1, flags 0, hash BLAKE2b (0), quorum 1, one signer (Ed25519 = 0).
  """
  @spec key(<<_::256>>) :: <<_::256>>
  def key(<<public_key::binary-32>>) do
    Blake2b.hash(
      <<@manifest_ns::binary, 1, 0, 0, 1, 1, 0, @signer_ns::binary, public_key::binary>>
    )
  end

  @doc "Discovery key: BLAKE2b of `\"hypercore\"` keyed with the Hypercore key."
  @spec discovery_key(<<_::256>>) :: <<_::256>>
  def discovery_key(public_key), do: Blake2b.hash("hypercore", key(public_key))

  @doc """
  Hash a raw data block (leaf node).

  Preimage: `<<0x00, byte_size(data)::64-little, data::binary>>`
  """
  @spec leaf_hash(binary()) :: node_hash()
  def leaf_hash(data) when is_binary(data) do
    Blake2b.hash(<<@leaf_type, byte_size(data)::64-little, data::binary>>)
  end

  @doc """
  Hash two `{size, hash}` children into a parent node hash.

  Preimage: `<<0x01, (left_size + right_size)::64-little, left::32-bytes, right::32-bytes>>`
  """
  @spec parent_hash({non_neg_integer(), node_hash()}, {non_neg_integer(), node_hash()}) ::
          node_hash()
  def parent_hash({left_size, <<left::binary-32>>}, {right_size, <<right::binary-32>>}) do
    Blake2b.hash(<<@parent_type, left_size + right_size::64-little, left::binary, right::binary>>)
  end

  @doc """
  Compute the signed root hash (Hypercore "tree hash") for a log of `length` blocks.

  `get_node` must return the stored `{size, hash}` for a given flat index.

  Preimage: `<<0x02>> <> for r in full_roots(2*length): <<hash::32-bytes, r::64-little, size::64-little>>`
  """
  @spec root_hash(non_neg_integer(), get_node_fun()) :: node_hash()
  def root_hash(length, get_node) when is_integer(length) and length >= 0 do
    roots =
      for r <- FlatTree.full_roots(2 * length), into: <<>> do
        {size, hash} = get_node.(r)
        <<hash::binary-32, r::64-little, size::64-little>>
      end

    Blake2b.hash(<<@root_type, roots::binary>>)
  end

  @doc """
  Compute the nodes that must be stored when `block` is appended at `index`.

  Returns `[{flat_index, size, hash}]` — the leaf node followed by every
  parent that becomes complete as a result of this append.

  A parent becomes complete when its rightmost span leaf `≤ 2 * index`,
  meaning both its children are now in the tree. `get_node` is called for
  sibling nodes not yet produced in this batch.
  """
  @spec nodes_for_append(non_neg_integer(), binary(), get_node_fun()) :: [node_entry()]
  def nodes_for_append(index, block, get_node)
      when is_integer(index) and index >= 0 and is_binary(block) do
    leaf_fi = 2 * index
    leaf = {byte_size(block), leaf_hash(block)}
    walk_parents(leaf_fi, leaf, index, get_node, [{leaf_fi, byte_size(block), elem(leaf, 1)}])
  end

  defp walk_parents(fi, node, index, get_node, acc) do
    parent_fi = FlatTree.parent(fi)
    {_left_leaf, right_leaf} = FlatTree.spans(parent_fi)

    if right_leaf <= 2 * index do
      sibling_fi = FlatTree.sibling(fi)

      sibling =
        case List.keyfind(acc, sibling_fi, 0) do
          {_, size, hash} -> {size, hash}
          nil -> get_node.(sibling_fi)
        end

      {size, hash} =
        parent = if fi < sibling_fi, do: join(node, sibling), else: join(sibling, node)

      walk_parents(parent_fi, parent, index, get_node, acc ++ [{parent_fi, size, hash}])
    else
      acc
    end
  end

  defp join({left_size, _} = left, {right_size, _} = right),
    do: {left_size + right_size, parent_hash(left, right)}

  @doc """
  Build a Merkle proof for block `index` in a log of `length` blocks.

  Returns `[{flat_index, size, hash}]`:
  - Sibling nodes along the path from leaf `2*index` up to its containing
    full root (per `full_roots(2*length)`), in bottom-up order.
  - All OTHER full roots, in left-to-right order.

  This is the same node order as a Hypercore proof for one block with an
  upgrade from length 0: `block.nodes` followed by `upgrade.nodes`.

  `get_node.(flat_index)` retrieves stored `{size, hash}` nodes.
  """
  @spec proof(non_neg_integer(), non_neg_integer(), get_node_fun()) :: [node_entry()]
  def proof(index, length, get_node)
      when is_integer(index) and is_integer(length) and index < length do
    leaf_fi = 2 * index
    roots = FlatTree.full_roots(2 * length)

    containing_root =
      Enum.find(roots, fn r ->
        {left, right} = FlatTree.spans(r)
        left <= leaf_fi and leaf_fi <= right
      end)

    path_nodes = collect_siblings(leaf_fi, containing_root, get_node, [])

    other_roots =
      roots
      |> Enum.reject(&(&1 == containing_root))
      |> Enum.map(&entry(&1, get_node))

    path_nodes ++ other_roots
  end

  defp collect_siblings(fi, root_fi, _get_node, acc) when fi == root_fi,
    do: Enum.reverse(acc)

  defp collect_siblings(fi, root_fi, get_node, acc) do
    sib = FlatTree.sibling(fi)
    collect_siblings(FlatTree.parent(fi), root_fi, get_node, [entry(sib, get_node) | acc])
  end

  defp entry(fi, get_node) do
    {size, hash} = get_node.(fi)
    {fi, size, hash}
  end

  @doc """
  Verify a Merkle proof for block `index` in a log of `length` blocks.

  Returns `{:ok, verified_nodes}` where `verified_nodes` is every
  `{flat_index, size, hash}` node proven correct (leaf, computed parents,
  proof nodes) — suitable for persisting to the node store.

  Left/right operand ordering in each `parent_hash` call is decided by flat
  index: the lower index is always the left child. This is why proof nodes
  carry their flat index on the wire.
  """
  @spec verify(
          non_neg_integer(),
          binary(),
          [node_entry()],
          non_neg_integer(),
          node_hash()
        ) :: {:ok, [node_entry()]} | {:error, atom()}
  def verify(index, block, proof_nodes, length, expected_root_hash)
      when is_integer(index) and is_integer(length) and index < length do
    leaf_fi = 2 * index
    leaf = {byte_size(block), leaf_hash(block)}
    roots = FlatTree.full_roots(2 * length)

    containing_root =
      Enum.find(roots, fn r ->
        {left, right} = FlatTree.spans(r)
        left <= leaf_fi and leaf_fi <= right
      end)

    other_root_fis = roots |> Enum.reject(&(&1 == containing_root)) |> MapSet.new()

    {path_siblings, other_root_nodes} =
      Enum.split_with(proof_nodes, fn {fi, _, _} -> not MapSet.member?(other_root_fis, fi) end)

    {{root_size, root_h}, computed_nodes} =
      fold_path(leaf_fi, leaf, path_siblings, [{leaf_fi, elem(leaf, 0), elem(leaf, 1)}])

    root_entries =
      Enum.reduce_while(roots, {:ok, []}, fn r, {:ok, acc} ->
        entry =
          if r == containing_root do
            {r, root_size, root_h}
          else
            List.keyfind(other_root_nodes, r, 0, :missing)
          end

        if entry == :missing do
          {:halt, {:error, :missing_proof_node}}
        else
          {:cont, {:ok, acc ++ [entry]}}
        end
      end)

    with {:ok, entries} <- root_entries do
      get_root_node = fn fi ->
        {^fi, size, hash} = List.keyfind(entries, fi, 0)
        {size, hash}
      end

      actual_root_hash = root_hash(length, get_root_node)

      if actual_root_hash == expected_root_hash do
        verified =
          (computed_nodes ++ entries ++ other_root_nodes)
          |> Enum.uniq_by(fn {fi, _, _} -> fi end)

        {:ok, verified}
      else
        {:error, :root_hash_mismatch}
      end
    end
  end

  def verify(_index, _block, _proof_nodes, _length, _root_hash) do
    {:error, :index_out_of_range}
  end

  defp fold_path(_fi, node, [], acc), do: {node, acc}

  defp fold_path(fi, node, [{sib_fi, sib_size, sib_hash} | rest], acc) do
    sibling = {sib_size, sib_hash}
    {size, hash} = parent = if fi < sib_fi, do: join(node, sibling), else: join(sibling, node)
    parent_fi = FlatTree.parent(fi)
    fold_path(parent_fi, parent, rest, acc ++ [{parent_fi, size, hash}])
  end

  @doc """
  Verify a signed head against the signer's Ed25519 `public_key`.

  `head` is `%{length: n, root_hash: <<_::256>>, signature: <<_::512>>}`.
  Returns `:ok` or `{:error, :invalid_signature}`.
  """
  @spec verify_head(
          %{length: non_neg_integer(), root_hash: <<_::256>>, signature: <<_::512>>},
          binary()
        ) :: :ok | {:error, :invalid_signature}
  def verify_head(%{length: length, root_hash: root_hash, signature: signature}, public_key) do
    if Hiveswarm.Crypto.verify(signable(public_key, length, root_hash), signature, public_key) do
      :ok
    else
      {:error, :invalid_signature}
    end
  end

  @doc """
  Sign a head for the given `length` and `root_hash`.

  Returns `%{length: length, root_hash: root_hash, signature: <<_::512>>}`.
  The signature is the raw Ed25519 signature; Hypercore wraps it on the wire
  as a one-signer multisig: `<<1, 0>> <> signature <> <<0, 0>>`.
  """
  @spec sign_head(non_neg_integer(), node_hash(), binary(), binary()) ::
          %{length: non_neg_integer(), root_hash: node_hash(), signature: <<_::512>>}
  def sign_head(length, root_hash, public_key, secret_key)
      when is_integer(length) and is_binary(root_hash) and is_binary(secret_key) do
    signature = Hiveswarm.Crypto.sign(signable(public_key, length, root_hash), secret_key)
    %{length: length, root_hash: root_hash, signature: signature}
  end

  # Hypercore treeSignable (lib/caps.js). Fork is always 0: Hive logs never truncate.
  defp signable(public_key, length, root_hash) do
    <<@tree_ns::binary, key(public_key)::binary, root_hash::binary-32, length::64-little,
      0::64-little>>
  end
end
