package com.example.communities_service.model;

import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.index.CompoundIndex;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.Instant;

@Document(collection = "room_members")
@CompoundIndex(name = "room_user_idx", def = "{'roomId': 1, 'username': 1}", unique = true)
public class RoomMember {

	@Id
	private String id;

	private String roomId;
	private String username;
	private Instant joinedAt;

	public RoomMember() {
	}

	public RoomMember(String roomId, String username, Instant joinedAt) {
		this.roomId = roomId;
		this.username = username;
		this.joinedAt = joinedAt;
	}

	public String getId() {
		return id;
	}

	public String getRoomId() {
		return roomId;
	}

	public String getUsername() {
		return username;
	}

	public Instant getJoinedAt() {
		return joinedAt;
	}

	public void setId(String id) {
		this.id = id;
	}

	public void setRoomId(String roomId) {
		this.roomId = roomId;
	}

	public void setUsername(String username) {
		this.username = username;
	}

	public void setJoinedAt(Instant joinedAt) {
		this.joinedAt = joinedAt;
	}
}
