package com.example.communities_service.model;

import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.Instant;

@Document("chatmessages")
public class ChatMessage {
	@Id
	private String id;

	private String roomId;
	private String sender; 
	private String content;
	private String type; 
	private Instant ts;
	

	public String getId() {
		return id;
	}

	public String getRoomId() {
		return roomId;
	}

	public String getSender() {
		return sender;
	}

	public String getContent() {
		return content;
	}

	public String getType() {
		return type;
	}

	public Instant getTs() {
		return ts;
	}

	public void setId(String id) {
		this.id = id;
	}

	public void setRoomId(String roomId) {
		this.roomId = roomId;
	}

	public void setSender(String sender) {
		this.sender = sender;
	}

	public void setContent(String content) {
		this.content = content;
	}

	public void setType(String type) {
		this.type = type;
	}

	public void setTs(Instant ts) {
		this.ts = ts;
	}
}
