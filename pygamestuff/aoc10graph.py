# state space explorer
# graph traversal

import pygame

def strset(s, i, value):
  return ''.join(value if j == i else c for j,c in enumerate(s))

def gridset(grid, x, y, value):
  return tuple(strset(col, y, value) if i == x else col for i,col in enumerate(grid))

def isempty(c):
  return c != '#'

def unfreeze(grid):
  return [[*l] for l in grid]

def freeze(grid):
  return tuple(''.join(l) for l in grid)

# a function that takes a state and returns the possible next states
def nextstates(state):
  opos,grid = state
  for dx,dy in [(0, 1), (1, 0), (0, -1), (-1, 0)]:
    pos = list(opos)
    for i,(x,y) in enumerate(pos):
      if isempty(grid[x + dx][y + dy]):
        pos[i] = (x + dx, y + dy)
    if all(not isempty(grid[x + dx][y + dy]) for x,y in opos):
      continue
    if all(isempty(grid[x + dx][y + dy]) for x,y in opos):
      yield (tuple(pos), grid), 0
    else:
      yield (tuple(pos), grid), 1

def rendergrid(surface, grid):
  for i,j,c in [(i, j, c) for i,row in enumerate(grid) for j,c in enumerate(row)]:
    color = None
    if c == '#':
      color = (247, 210, 88)
    if c == '.' or c == '@':
      color = (186, 186, 186)
    if c == 'S':
      color = (0, 255, 0)
    pygame.draw.rect(surface, color, (j * 4 + 50, i * 4 + 50, 4, 4))

def renderstate(surface, state):
  pos,grid = state
  rendergrid(surface, grid)
  for x,y in pos:
    pygame.draw.rect(surface, (255, 0, 255), (y * 4 + 52, x * 4 + 51, 2, 2))

def renderstate2(surface, state): # for collapsed
  grid = next(iter(state))[1]
  rendergrid(surface, grid)
  for pos,grid in state:
    for x,y in pos:
      pygame.draw.rect(surface, (255, 0, 255), (y * 4 + 52, x * 4 + 51, 2, 2))

# a traversal function
def traverse(initial, nextstates):
  states = {}
  newstates = {initial}
  while len(newstates) > 0:
    state = newstates.pop()
    added = dict(nextstates(state))
    states[state] = added
    for state in added:
      if state not in states:
        newstates.add(state)
  return states

def collapse(graph):
  # collapse edges of type 0
  nodes = set(graph)
  quotient = {}
  collapsed = {}
  while len(nodes) > 0:
    # traversal of the subgraph reachable from a node using only edges of type 0
    # probably breadth first but it's implementation defined probably
    tovisit = {nodes.pop()}
    group = set()
    while len(tovisit) > 0:
      node = tovisit.pop()
      group.add(node)
      quotient[node] = group
      for nextnode,edgekind in graph[node].items():
        if edgekind == 0 and nextnode in nodes and node in graph[nextnode]:
          nodes.remove(nextnode)
          tovisit.add(nextnode)
    collapsed[frozenset(group)] = {}
  for n1,n2,kind in ((n1, n2, kind) for n1,edges in graph.items() for n2,kind in edges.items()):
    if frozenset(quotient[n1]) == frozenset(quotient[n2]):
      continue
    if frozenset(quotient[n1]) not in collapsed:
      collapsed[frozenset(quotient[n1])] = {}
    collapsed[frozenset(quotient[n1])][frozenset(quotient[n2])] = kind # assume there is only one kind of edge between any two groups
  return collapsed

def toindexes(graph):
  vertices = [*graph]
  mapping = {k:i for i,k in enumerate(vertices)}
  return vertices, {mapping[n1]:{mapping[n2]:edge for n2,edge in edges.items()} for n1,edges in graph.items()}

def classify(graph, classifier):
  return {node:classifier(node) for node in graph}

def classify1(state):
  pos,grid = state
  if pos == opos:
    return 1
  if all(grid[x][y] == 'S' for x,y in pos):
    return 1
  return 0

def classify2(state):
  pos,grid = next(iter(state))
  if all(grid[x][y] == 'S' for x,y in pos):
    return 1
  return 0

#file,regioni,indexes = 'input10', 0, [0, 1, 2]
file,regioni,indexes = 'input10', 4, [0, 1]
#file,regioni,indexes = 'input10', 4, [0]
#file,regioni,indexes = 'input10', 1, [0, 2, 5]
#file,regioni,indexes = 'input10-3', 0, [0, 1, 2]
#file,regioni,indexes = 'input10-3', 1, [0, 1, 2, 3, 4]

with open(f'C:\\Users\\bvh\\Downloads\\{file}') as f:
  data = f.read()

regions = data.split('\n\n')

regiondata = regions[regioni]

print(regiondata.count('@'), regiondata.count('.'))

region = regiondata.split('\n')

opos = pos = tuple([(x, y) for x,row in enumerate(region) for y,c in enumerate(row) if c == '@'][i] for i in indexes)
grid = tuple(region)

fullgraph = traverse((pos, grid), nextstates)

vertices,graph = toindexes(fullgraph)

kinds = classify(fullgraph, classify1)

#collapsedgraph = collapse(fullgraph)
#cvertices,cgraph = toindexes(collapsedgraph)

#ckinds = classify(collapsedgraph, classify2)

#print(vertices, graph, kinds)
#print(cvertices, cgraph, ckinds)

import pggraph
pggraph.cs = 0.05
pggraph.l = 0.3
pggraph.cr = 0.012

if True:
  pggraph.run(vertices, graph, kinds, renderstate, sparse = True)
else:
  pggraph.run(cvertices, cgraph, ckinds, renderstate2, sparse = True)