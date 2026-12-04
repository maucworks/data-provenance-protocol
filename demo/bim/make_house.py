#!/usr/bin/env python3
"""Parametric house generator for the BIM demonstrator (WP-11, spike).

Reads house.yaml (footprint, storeys, heights, openings) and writes the
ifckit JSON recipe, which `build_from_json` turns into an IFC model.
Rectangular footprint, four basic_wall walls per storey, one door in
the south wall, windows elsewhere. Deterministic for fixed parameters.
"""
# Generated with the assistance of an AI coding tool.

from __future__ import annotations

import json
import sys
from pathlib import Path


def wall(
    id_: str,
    name: str,
    x0: float,
    y0: float,
    x1: float,
    y1: float,
    thickness: float,
    height: float,
    z: float,
    doors: list | None = None,
    windows: list | None = None,
) -> dict:
    dx, dy = x1 - x0, y1 - y0
    length = abs(dx) + abs(dy)
    # Wall runs along its length axis; thickness extends in +normal.
    if abs(dx) >= abs(dy):
        footprint = [
            [x0, y0, 0.0],
            [x1, y0, 0.0],
            [x1, y0 + thickness, 0.0],
            [x0, y0 + thickness, 0.0],
        ]
        origin = {"x": min(x0, x1), "y": y0, "z": z}
    else:
        footprint = [
            [x0, y0, 0.0],
            [x0 + thickness, y0, 0.0],
            [x0 + thickness, y1, 0.0],
            [x0, y1, 0.0],
        ]
        origin = {"x": x0, "y": min(y0, y1), "z": z}
    _ = length
    element: dict = {
        "id": id_,
        "type": "basic_wall",
        "data": {
            "type": "basic_wall",
            "name": name,
            "footprint": footprint,
            "height": height,
            "plane": {
                "origin": origin,
                "x_axis": {"x": 1.0, "y": 0.0, "z": 0.0},
                "y_axis": {"x": 0.0, "y": 1.0, "z": 0.0},
            },
        },
    }
    if doors:
        element["doors"] = doors
    if windows:
        element["windows"] = windows
    return element


def opening(
    name: str,
    kind: str,
    at: float,
    width: float,
    height: float,
    sill: float,
    type_ref: str,
) -> dict:
    return {
        "name": name,
        "plane": {
            "origin": {"x": at, "y": 0.0, "z": sill},
            "x_axis": {"x": 1.0, "y": 0.0, "z": 0.0},
            "y_axis": {"x": 0.0, "y": 0.0, "z": 1.0},
        },
        "overall_width": width,
        "overall_height": height,
        "type_ref": type_ref,
    }


def make_house(params: dict) -> dict:
    width = float(params["footprint"]["width"])
    depth = float(params["footprint"]["depth"])
    thickness = float(params.get("wall_thickness", 300.0))
    storey_height = float(params.get("storey_height", 3000.0))
    n = int(params.get("storeys", 1))
    win_w, win_h, win_sill = 1200.0, 1000.0, 800.0
    door_w, door_h = 1000.0, 2300.0

    buildings = [
        {
            "name": params.get("name", "Parametric House"),
            "storeys": [],
        }
    ]
    for s in range(n):
        z = s * storey_height
        walls = [
            wall(
                f"wall-s{s}",
                f"South wall {s}",
                0.0,
                0.0,
                width,
                0.0,
                thickness,
                storey_height,
                z,
                doors=[
                    opening(
                        f"D-s{s}",
                        "doors",
                        width / 2 - door_w / 2,
                        door_w,
                        door_h,
                        0.0,
                        "DT-1000x2300",
                    )
                ]
                if s == 0
                else None,
            ),
            wall(
                f"wall-n{s}",
                f"North wall {s}",
                width,
                depth,
                0.0,
                depth,
                thickness,
                storey_height,
                z,
                windows=[
                    opening(
                        "W",
                        "windows",
                        width / 2 - win_w / 2,
                        win_w,
                        win_h,
                        win_sill,
                        "WT-1200x1000",
                    )
                ],
            ),
            wall(
                f"wall-w{s}",
                f"West wall {s}",
                0.0,
                depth,
                0.0,
                0.0,
                thickness,
                storey_height,
                z,
                windows=[
                    opening(
                        "W",
                        "windows",
                        depth / 2 - win_w / 2,
                        win_w,
                        win_h,
                        win_sill,
                        "WT-1200x1000",
                    )
                ],
            ),
            wall(
                f"wall-e{s}",
                f"East wall {s}",
                width,
                0.0,
                width,
                depth,
                thickness,
                storey_height,
                z,
                windows=[
                    opening(
                        "W",
                        "windows",
                        depth / 2 - win_w / 2,
                        win_w,
                        win_h,
                        win_sill,
                        "WT-1200x1000",
                    )
                ],
            ),
        ]
        buildings[0]["storeys"].append(
            {
                "name": f"Storey {s}",
                "elevation": z,
                "elements": walls,
            }
        )
    return {
        "ifc_version": "IFC4",
        "project": {
            "name": params.get("name", "Parametric House"),
            "author": "ifckit-demo",
        },
        "unit": "MILLIMETRE",
        "site": {"name": params.get("site", "Demo Site")},
        "window_types": [
            {
                "name": "WT-1200x1000",
                "overall_width": win_w,
                "overall_height": win_h,
                "lining_thickness": 10.0,
                "lining_depth": 100.0,
                "component_graph": "fixed_casement",
            }
        ],
        "door_types": [
            {
                "name": "DT-1000x2300",
                "overall_width": door_w,
                "overall_height": door_h,
                "lining_thickness": 10.0,
                "lining_depth": 150.0,
                "component_graph": "fixed_casement",
            }
        ],
        "buildings": buildings,
    }


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: make_house.py house.yaml house.json", file=sys.stderr)
        return 2
    import yaml  # type: ignore[import-not-found]

    params = yaml.safe_load(Path(sys.argv[1]).read_text(encoding="utf-8"))
    recipe = make_house(params)
    Path(sys.argv[2]).write_text(json.dumps(recipe, indent=2) + "\n", encoding="utf-8")
    n_walls = sum(
        len(st["elements"]) for b in recipe["buildings"] for st in b["storeys"]
    )
    print(
        f"wrote {sys.argv[2]}: {n_walls} walls, "
        f"{len(recipe['buildings'][0]['storeys'])} storeys"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
