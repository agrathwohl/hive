defmodule Hive.MerkleTree do
  @moduledoc """
  Merkle tree operations for Hive append-only logs.

  Implements the flat-tree Merkle structure over `Hive.FlatTree` indexing.
  All hashing is delegated to `Hiveswarm.Crypto.hash/1`.

  Node hashes are stored by flat index (even = leaf, odd = parent).
  The tree is built by appending blocks one at a time; each append
  completes zero or more parent nodes deterministically.
  """

  alias Hive.FlatTree

  @type flat_index :: non_neg_integer()
  @type node_hash :: <<_::256>>
  @type node_entry :: {flat_index(), node_hash()}
  @type get_node_fun :: (flat_index() -> node_hash())

  # Domain separation bytes per spec (§ "Identity & crypto").
  @leaf_domain <<0x00>>
  @parent_domain <<0x01>>
  @root_domain <<0x02>>

  @doc """
  Hash a raw data block (leaf node).

  Preimage: `<<0x00, byte_size(data)::64, data::binary>>`
  """
  @spec leaf_hash(binary()) :: node_hash()
  def leaf_hash(data) when is_binary(data) do
    Hiveswarm.Crypto.hash(<<@leaf_domain::binary, byte_size(data)::64, data::binary>>)
  end

  @doc """
  Hash two child hashes into a parent node hash.

  Preimage: `<<0x01, left::binary-32, right::binary-32>>`
  """
  @spec parent_hash(node_hash(), node_hash()) :: node_hash()
  def parent_hash(<<left::binary-32>>, <<right::binary-32>>) do
    Hiveswarm.Crypto.hash(<<@parent_domain::binary, left::binary, right::binary>>)
  end

  @doc """
  Compute the signed root hash for a log of `length` blocks.

  `get_node` must return the stored hash for a given flat index.

  Preimage: `<<0x02, length::64>> <> for r in full_roots(2*length): <<r::64, hash(r)::binary-32>>`
  """
  @spec root_hash(non_neg_integer(), get_node_fun()) :: node_hash()
  def root_hash(length, get_node) when is_integer(length) and length >= 0 do
    roots = FlatTree.full_roots(2 * length)

    suffix =
      Enum.map_join(roots, fn r ->
        h = get_node.(r)
        <<r::64, h::binary>>
      end)

    Hiveswarm.Crypto.hash(<<@root_domain::binary, length::64, suffix::binary>>)
  end

  @doc """
  Compute the nodes that must be stored when block `index` is appended.

  Returns `[{flat_index, hash}]` — the leaf node followed by every parent
  that becomes complete as a result of this append.

  A parent becomes complete when its rightmost span leaf `≤ 2 * index`,
  meaning both its children are now in the tree. `get_node` is called for
  sibling hashes not yet produced in this batch.
  """
  @spec nodes_for_append(non_neg_integer(), node_hash(), get_node_fun()) :: [node_entry()]
  def nodes_for_append(index, leaf_h, get_node)
      when is_integer(index) and index >= 0 and is_binary(leaf_h) do
    leaf_fi = 2 * index
    walk_parents(leaf_fi, leaf_h, index, get_node, [{leaf_fi, leaf_h}])
  end

  defp walk_parents(fi, hash, index, get_node, acc) do
    parent_fi = FlatTree.parent(fi)
    {_left_leaf, right_leaf} = FlatTree.spans(parent_fi)

    if right_leaf <= 2 * index do
      sibling_fi = FlatTree.sibling(fi)

      sibling_hash =
        case Enum.find(acc, fn {f, _} -> f == sibling_fi end) do
          {_, h} -> h
          nil -> get_node.(sibling_fi)
        end

      {left_hash, right_hash} =
        if fi < sibling_fi, do: {hash, sibling_hash}, else: {sibling_hash, hash}

      parent_h = parent_hash(left_hash, right_hash)
      walk_parents(parent_fi, parent_h, index, get_node, acc ++ [{parent_fi, parent_h}])
    else
      acc
    end
  end

  @doc """
  Build a Merkle proof for block `index` in a log of `length` blocks.

  Returns `[{flat_index, hash}]`:
  - Sibling hashes along the path from leaf `2*index` up to its containing
    full root (per `full_roots(2*length)`), in bottom-up order.
  - Hashes of all OTHER full roots, in left-to-right order.

  `get_node.(flat_index)` retrieves stored node hashes.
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
      |> Enum.map(fn r -> {r, get_node.(r)} end)

    path_nodes ++ other_roots
  end

  defp collect_siblings(fi, root_fi, _get_node, acc) when fi == root_fi,
    do: Enum.reverse(acc)

  defp collect_siblings(fi, root_fi, get_node, acc) do
    sib = FlatTree.sibling(fi)
    sib_hash = get_node.(sib)
    collect_siblings(FlatTree.parent(fi), root_fi, get_node, [{sib, sib_hash} | acc])
  end

  @doc """
  Verify a Merkle proof for block `index` in a log of `length` blocks.

  Returns `{:ok, verified_nodes}` where `verified_nodes` is every
  `{flat_index, hash}` pair proven correct (leaf, computed parents, proof
  nodes) — suitable for persisting to the node store.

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
    leaf_h = leaf_hash(block)
    roots = FlatTree.full_roots(2 * length)

    containing_root =
      Enum.find(roots, fn r ->
        {left, right} = FlatTree.spans(r)
        left <= leaf_fi and leaf_fi <= right
      end)

    other_root_fis = roots |> Enum.reject(&(&1 == containing_root)) |> MapSet.new()

    {path_siblings, other_root_nodes} =
      Enum.split_with(proof_nodes, fn {fi, _} -> not MapSet.member?(other_root_fis, fi) end)

    {computed_root_hash, computed_nodes} =
      fold_path(leaf_fi, leaf_h, path_siblings, [{leaf_fi, leaf_h}])

    root_entries =
      Enum.reduce_while(roots, {:ok, []}, fn r, {:ok, acc} ->
        entry =
          if r == containing_root do
            {r, computed_root_hash}
          else
            case Enum.find(other_root_nodes, fn {fi, _} -> fi == r end) do
              nil -> :missing
              e -> e
            end
          end

        if entry == :missing do
          {:halt, {:error, :missing_proof_node}}
        else
          {:cont, {:ok, acc ++ [entry]}}
        end
      end)

    with {:ok, entries} <- root_entries do
      get_root_node = fn fi ->
        {^fi, h} = Enum.find(entries, fn {f, _} -> f == fi end)
        h
      end

      actual_root_hash = root_hash(length, get_root_node)

      if actual_root_hash == expected_root_hash do
        verified =
          (computed_nodes ++ entries ++ other_root_nodes)
          |> Enum.uniq_by(fn {fi, _} -> fi end)

        {:ok, verified}
      else
        {:error, :root_hash_mismatch}
      end
    end
  end

  def verify(_index, _block, _proof_nodes, _length, _root_hash) do
    {:error, :index_out_of_range}
  end

  defp fold_path(_fi, hash, [], acc), do: {hash, acc}

  defp fold_path(fi, hash, [{sib_fi, sib_hash} | rest], acc) do
    {left_hash, right_hash} =
      if fi < sib_fi, do: {hash, sib_hash}, else: {sib_hash, hash}

    parent_h = parent_hash(left_hash, right_hash)
    parent_fi = FlatTree.parent(fi)
    fold_path(parent_fi, parent_h, rest, acc ++ [{parent_fi, parent_h}])
  end

  @doc """
  Verify a signed head.

  `head` is `%{length: n, root_hash: <<_::256>>, signature: <<_::512>>}`.
  Returns `:ok` or `{:error, :invalid_signature}`.
  """
  @spec verify_head(
          %{length: non_neg_integer(), root_hash: <<_::256>>, signature: <<_::512>>},
          binary()
        ) :: :ok | {:error, :invalid_signature}
  def verify_head(%{length: length, root_hash: root_hash, signature: signature}, public_key) do
    message = <<"hive-head-v1", length::64, root_hash::binary>>

    if Hiveswarm.Crypto.verify(message, signature, public_key) do
      :ok
    else
      {:error, :invalid_signature}
    end
  end

  @doc """
  Sign a head for the given `length` and `root_hash`.

  Returns `%{length: length, root_hash: root_hash, signature: <<_::512>>}`.
  """
  @spec sign_head(non_neg_integer(), node_hash(), binary()) ::
          %{length: non_neg_integer(), root_hash: node_hash(), signature: <<_::512>>}
  def sign_head(length, root_hash, secret_key)
      when is_integer(length) and is_binary(root_hash) and is_binary(secret_key) do
    message = <<"hive-head-v1", length::64, root_hash::binary>>
    signature = Hiveswarm.Crypto.sign(message, secret_key)
    %{length: length, root_hash: root_hash, signature: signature}
  end
end
