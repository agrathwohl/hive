defmodule Hive.Swarm.Announcer do
  use GenServer, restart: :temporary

  @interval_ms :timer.minutes(30)

  def start_link(opts) do
    name = Keyword.fetch!(opts, :name)
    GenServer.start_link(__MODULE__, opts, name: name)
  end

  @impl true
  def init(opts) do
    dk = Keyword.fetch!(opts, :discovery_key)
    schedule()
    {:ok, %{discovery_key: dk}}
  end

  @impl true
  def handle_info(:reannounce, state) do
    Hive.Swarm.do_put(state.discovery_key)
    schedule()
    {:noreply, state}
  end

  def handle_info(_, state), do: {:noreply, state}

  defp schedule do
    Process.send_after(self(), :reannounce, @interval_ms)
  end
end
