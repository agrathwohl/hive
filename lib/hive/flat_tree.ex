defmodule Hive.FlatTree do
  @moduledoc """
  Binary in-order flat-tree indexing.

  Leaves are even flat indexes: block `i` lives at flat index `2*i`.
  Internal nodes occupy odd flat indexes. The layout is identical to
  the flat-tree convention used by the Hypercore family of protocols,
  but this implementation carries no wire or storage compatibility
  obligations — it is a pure integer algebra module with no side effects.

  All functions operate on non-negative integers. No deps required.
  """

  import Bitwise

  @type flat_index :: non_neg_integer()
  @type depth :: non_neg_integer()
  @type offset :: non_neg_integer()

  @doc """
  Depth of a node in the tree — equal to the number of trailing 1-bits.

      iex> Hive.FlatTree.depth(0)
      0
      iex> Hive.FlatTree.depth(1)
      1
      iex> Hive.FlatTree.depth(3)
      2
  """
  @spec depth(flat_index()) :: depth()
  def depth(i) when is_integer(i) and i >= 0 do
    # Count trailing 1-bits: complement flips all bits, then count trailing zeros.
    count_trailing_ones(i, 0)
  end

  defp count_trailing_ones(i, acc) do
    if (i &&& 1) == 1 do
      count_trailing_ones(i >>> 1, acc + 1)
    else
      acc
    end
  end

  @doc """
  Left-to-right index among all nodes at the same depth.

      iex> Hive.FlatTree.offset(0)
      0
      iex> Hive.FlatTree.offset(1)
      0
      iex> Hive.FlatTree.offset(5)
      1
  """
  @spec offset(flat_index()) :: offset()
  def offset(i) when is_integer(i) and i >= 0 do
    d = depth(i)
    # Divides the flat index by the node spacing (2^(d+1)) — shifting right
    # by (d+1) bits gives the 0-based left-to-right position at depth d.
    i >>> (d + 1)
  end

  @doc """
  Flat index from depth and offset. Inverse of `{depth(i), offset(i)}`.

      index(d, o) = (1 <<< d) - 1 + o * (1 <<< (d + 1))

      iex> Hive.FlatTree.index(0, 0)
      0
      iex> Hive.FlatTree.index(1, 0)
      1
      iex> Hive.FlatTree.index(0, 1)
      2
  """
  @spec index(depth(), offset()) :: flat_index()
  def index(d, o) when is_integer(d) and d >= 0 and is_integer(o) and o >= 0 do
    (1 <<< d) - 1 + o * (1 <<< (d + 1))
  end

  @doc """
  Parent of node `i`. Every node (including leaves) has a parent.

      iex> Hive.FlatTree.parent(0)
      1
      iex> Hive.FlatTree.parent(2)
      1
      iex> Hive.FlatTree.parent(1)
      3
  """
  @spec parent(flat_index()) :: flat_index()
  def parent(i) when is_integer(i) and i >= 0 do
    d = depth(i)
    o = offset(i)
    index(d + 1, o >>> 1)
  end

  @doc """
  Sibling of node `i` — the other child sharing the same parent.
  `sibling(sibling(i)) == i` for all `i`.

      iex> Hive.FlatTree.sibling(0)
      2
      iex> Hive.FlatTree.sibling(2)
      0
      iex> Hive.FlatTree.sibling(1)
      5
  """
  @spec sibling(flat_index()) :: flat_index()
  def sibling(i) when is_integer(i) and i >= 0 do
    d = depth(i)
    o = offset(i)
    # XOR the lowest offset bit to toggle between left and right sibling.
    index(d, bxor(o, 1))
  end

  @doc """
  Children of node `i`.

  Returns `:none` for leaf nodes (depth 0), or `{left, right}` for
  internal nodes.

      iex> Hive.FlatTree.children(1)
      {0, 2}
      iex> Hive.FlatTree.children(3)
      {1, 5}
      iex> Hive.FlatTree.children(0)
      :none
  """
  @spec children(flat_index()) :: :none | {flat_index(), flat_index()}
  def children(i) when is_integer(i) and i >= 0 do
    d = depth(i)

    if d == 0 do
      :none
    else
      o = offset(i)
      {index(d - 1, 2 * o), index(d - 1, 2 * o + 1)}
    end
  end

  @doc """
  Leftmost and rightmost leaf flat indexes covered by the subtree rooted at `i`.

      iex> Hive.FlatTree.spans(3)
      {0, 6}
      iex> Hive.FlatTree.spans(1)
      {0, 2}
      iex> Hive.FlatTree.spans(4)
      {4, 4}
  """
  @spec spans(flat_index()) :: {flat_index(), flat_index()}
  def spans(i) when is_integer(i) and i >= 0 do
    {leftmost_leaf(i), rightmost_leaf(i)}
  end

  defp leftmost_leaf(i) do
    case children(i) do
      :none -> i
      {left, _right} -> leftmost_leaf(left)
    end
  end

  defp rightmost_leaf(i) do
    case children(i) do
      :none -> i
      {_left, right} -> rightmost_leaf(right)
    end
  end

  @doc """
  Flat indexes of complete subtree roots covering `n` items (where `n` is
  even and equals `2 * block_count`), listed left to right.

  The algorithm maintains a block count and peels off the largest power-of-two
  prefix on each iteration:

      count = n div 2   # block count, NOT n
      offset = 0
      while count > 0:
        factor = largest power of 2 ≤ count
        emit offset*2 + factor - 1
        offset += factor
        count  -= factor

      iex> Hive.FlatTree.full_roots(0)
      []
      iex> Hive.FlatTree.full_roots(2)
      [0]
      iex> Hive.FlatTree.full_roots(4)
      [1]
      iex> Hive.FlatTree.full_roots(6)
      [1, 4]
  """
  @spec full_roots(non_neg_integer()) :: [flat_index()]
  def full_roots(n) when is_integer(n) and n >= 0 and rem(n, 2) == 0 do
    do_full_roots(n >>> 1, 0, [])
  end

  defp do_full_roots(0, _offset, acc), do: Enum.reverse(acc)

  defp do_full_roots(count, offset, acc) do
    factor = largest_power_of_two(count)
    root = offset * 2 + factor - 1
    do_full_roots(count - factor, offset + factor, [root | acc])
  end

  # Largest power of two that is <= n (n > 0).
  defp largest_power_of_two(n) do
    # Shift right until only one bit remains, then shift back.
    do_largest_pow2(n, 1)
  end

  defp do_largest_pow2(n, p) when p <<< 1 > n, do: p
  defp do_largest_pow2(n, p), do: do_largest_pow2(n, p <<< 1)
end
